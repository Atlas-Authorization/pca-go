package pca

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func p8xSsfConfig() map[string]any {
	return map[string]any{"stream_id": "s1", "iss": "https://iss", "aud": "a", "events_supported": []any{"e1"}, "events_delivered": []any{"e1"},
		"delivery": map[string]any{"method": DeliveryPush, "endpoint_url": "https://x.test/y"}}
}

func p8xSetPayload(t *testing.T, set string) map[string]any {
	t.Helper()
	parts := strings.Split(set, ".")
	if len(parts) != 3 {
		t.Fatalf("set: %q", set)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var pl map[string]any
	if err := json.Unmarshal(raw, &pl); err != nil {
		t.Fatal(err)
	}
	return pl
}

func TestP8xSsfJsWhitespaceMembers(t *testing.T) {
	for _, r := range []rune{'\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2000, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff} {
		if !jsWhitespace(r) {
			t.Errorf("U+%04X is whitespace", r)
		}
	}
	for _, r := range []rune{0x202a, 0x2030, 0x205e, 0x2060, 0x3001, 0xfefe, 0x1681, 0x9f, 0xa1} {
		if jsWhitespace(r) {
			t.Errorf("U+%04X is not whitespace", r)
		}
	}
}

func TestP8xSsfValidateStreamConfigListForms(t *testing.T) {
	c := p8xSsfConfig()
	c["aud"] = []any{"x"}
	if p := ValidateStreamConfig(c); len(p) != 0 {
		t.Fatalf("a one-element aud list is valid: %v", p)
	}
	c = p8xSsfConfig()
	c["events_requested"] = "bad"
	found := false
	for _, p := range ValidateStreamConfig(c) {
		found = found || p == "events_requested must be a non-empty array of URIs"
	}
	if !found {
		t.Fatalf("a present, malformed events_requested is reported")
	}
}

func TestP8xSsfSlice16Boundaries(t *testing.T) {
	const hiGrin = "\xed\xa0\xbd"
	if got := sigSlice16(hiGrin+"\xee\x80\x80", 2); got != hiGrin+"\xee\x80\x80" {
		t.Errorf("a high surrogate before U+E000 stays lone: %q", got)
	}
	s := "a\xffb"
	if got := sigSlice16(s, len(utf16Units(s))); got != s {
		t.Errorf("a string that fits is returned as given: %q", got)
	}
}

func TestP8xSsfHealthRecordEventFloorsAtZero(t *testing.T) {
	h := NewStreamHealth(map[string]any{}, nil)
	h.RecordEvent(0.5)
	if r := h.Report(1); r.LastEventAt == nil || *r.LastEventAt != 0.5 {
		t.Fatalf("last event: %v", r.LastEventAt)
	}
	h = NewStreamHealth(map[string]any{}, nil)
	h.RecordEvent(-5)
	if r := h.Report(1); r.LastEventAt == nil || *r.LastEventAt != 0 {
		t.Fatalf("a negative time floors at 0: %v", r.LastEventAt)
	}
}

func TestP8xSsfHealthInfiniteNowIssuesNothingAndExpiresNothing(t *testing.T) {
	h := NewStreamHealth(map[string]any{}, nil)
	state := h.RequestVerification(100)
	if state == "" {
		t.Fatal("a state is issued")
	}
	if got := h.RequestVerification(math.Inf(1)); got != "" {
		t.Fatalf("an infinite clock issues nothing: %q", got)
	}
	if !h.AckVerification(state, 100) {
		t.Fatal("the earlier state is still pending")
	}
}

func TestP8xSsfHealthPendingLimitStateLengthAndTimeout(t *testing.T) {
	h := NewStreamHealth(map[string]any{}, nil)
	var first string
	for i := 0; i < 16; i++ {
		s := h.RequestVerification(100)
		if s == "" {
			t.Fatalf("request %d is within the 16 pending limit", i)
		}
		if len(s) != 22 {
			t.Fatalf("a state is 16 random bytes (22 base64url characters): %q", s)
		}
		if i == 0 {
			first = s
		}
	}
	if got := h.RequestVerification(100); got != "" {
		t.Fatalf("the 17th pending request is refused: %q", got)
	}
	if !h.AckVerification(first, 160) {
		t.Fatal("the default verify timeout is 60 s: acking at the exact expiry works")
	}
	if got := h.RequestVerification(1000); got == "" {
		t.Fatal("expired states no longer count as pending")
	}
}

func TestP8xSsfVerificationSetWithoutAStringStreamIdHasNoSubject(t *testing.T) {
	streams := map[string]*VerificationStream{"s1": {Config: map[string]any{"iss": "https://iss", "aud": "a"}}}
	out, err := HandleVerificationRequest(streams, map[string]any{"stream_id": "s1"}, 1000, make([]byte, 32))
	if err != nil || out.Status != 204 {
		t.Fatalf("got %+v %v", out, err)
	}
	pl := p8xSetPayload(t, out.SET)
	if _, has := pl["sub"]; has {
		t.Fatalf("no sub claim without a string stream_id: %v", pl)
	}
	if _, has := pl["sub_id"]; has {
		t.Fatalf("no sub_id claim without a string stream_id: %v", pl)
	}
}

func TestP8xSsfPushResponseNilPointer(t *testing.T) {
	got, err := PushResponse((*ReceiveSETResult)(nil))
	if err == nil || err.Error() != "Cannot read properties of null (reading 'ok')" || got != nil {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP8xSsfAssuranceDirectionIgnoresNonStringLevels(t *testing.T) {
	set, err := AssuranceLevelChangeSET(CaepSETArgs{Issuer: "https://iss", Audience: "a", Key: make([]byte, 32), Now: 1000,
		Event: map[string]any{"previous_level": float64(5), "current_level": "x"}, Order: []string{"", "x"}})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := p8xSetPayload(t, set)["events"].(map[string]any)
	body, _ := ev[SetEventTypes["assuranceLevelChange"]].(map[string]any)
	if body == nil {
		t.Fatalf("events: %v", ev)
	}
	if _, has := body["change_direction"]; has {
		t.Fatalf("a non-string previous_level has no known position: %v", body)
	}
}

func TestP8xSsfRecordCloneIsDeepForStringsPointersAndSubjects(t *testing.T) {
	reason := "why"
	r := &StreamRecord{Config: map[string]any{"x": []string{"a"}}, StatusReason: &reason, Subjects: map[string]bool{"k": true}}
	c := r.Clone()
	c.Config["x"].([]string)[0] = "b"
	if r.Config["x"].([]string)[0] != "a" {
		t.Fatal("the clone shares a []string in the config")
	}
	if c.StatusReason == r.StatusReason || *c.StatusReason != "why" {
		t.Fatal("the status reason is copied")
	}
	*c.StatusReason = "other"
	if reason != "why" {
		t.Fatal("the clone shares the status reason")
	}
	c.Subjects["z"] = true
	if _, has := r.Subjects["z"]; has {
		t.Fatal("the clone shares the subjects map")
	}
}

func TestP8xSsfManagementDefaults(t *testing.T) {
	h := SsfManagementHandler(SsfManageOptions{Store: NewMemoryStreamStore()}, func(SsfRequest) (*SsfReceiver, error) { return nil, nil })
	if id := h.o.NewID(); len(id) != 16 {
		t.Errorf("a default id is 12 random bytes (16 characters): %q", id)
	}
	if h.o.MaxSubjectsPerStream != 10000 {
		t.Errorf("default subject limit: %v", h.o.MaxSubjectsPerStream)
	}
	if d := math.Abs(h.o.Now() - float64(time.Now().Unix())); d > 5 {
		t.Errorf("default clock is epoch seconds, off by %v", d)
	}
}

func p8xSsfAuth(rcv *SsfReceiver, err error) func(SsfRequest) (*SsfReceiver, error) {
	return func(SsfRequest) (*SsfReceiver, error) { return rcv, err }
}

func TestP8xSsfHandleErrorShapes(t *testing.T) {
	rcv := &SsfReceiver{ID: "r1", Aud: "a"}
	newH := func(a func(SsfRequest) (*SsfReceiver, error)) *SsfManagement {
		return SsfManagementHandler(SsfManageOptions{Store: NewMemoryStreamStore(), Issuer: "https://iss"}, a)
	}
	body := func(r SsfResponse) string {
		m, _ := r.Body.(map[string]any)
		s, _ := m["error"].(string)
		return s
	}
	if r := newH(p8xSsfAuth(nil, errors.New("auth down"))).Handle(SsfRequest{Method: "GET", Path: "/ssf/configuration"}); r.Status != 500 || body(r) != "server_error" {
		t.Errorf("authenticator error: %d %v", r.Status, r.Body)
	}
	if r := newH(p8xSsfAuth(rcv, nil)).Handle(map[string]any{"method": "GET"}); r.Status != 500 || body(r) != "server_error" {
		t.Errorf("a request without a path: %d %v", r.Status, r.Body)
	}
	if r := newH(p8xSsfAuth(rcv, nil)).Handle(&SsfRequest{Method: "GET", Path: "/ssf/configuration"}); r.Status != 200 {
		t.Errorf("a request pointer is served: %d %v", r.Status, r.Body)
	}
	var nilReq *SsfRequest
	if r := newH(p8xSsfAuth(nil, nil)).Handle(nilReq); r.Status != 401 {
		t.Errorf("a nil request is still authenticated first: %d %v", r.Status, r.Body)
	}
	if r := newH(p8xSsfAuth(rcv, nil)).Handle(nilReq); r.Status != 500 || body(r) != "server_error" {
		t.Errorf("a nil request is a server error: %d %v", r.Status, r.Body)
	}
}

type p8xListFailStore struct{ *MemoryStreamStore }

func (p8xListFailStore) ListByReceiver(string) ([]StreamEntry, error) {
	return nil, errors.New("list failed")
}

func TestP8xSsfListFailureIs500(t *testing.T) {
	h := SsfManagementHandler(SsfManageOptions{Store: p8xListFailStore{NewMemoryStreamStore()}, Issuer: "https://iss", EventsSupported: []string{"e1"}},
		p8xSsfAuth(&SsfReceiver{ID: "r1", Aud: "a"}, nil))
	for name, req := range map[string]SsfRequest{
		"create": {Method: "POST", Path: "/ssf/configuration", Body: map[string]any{}},
		"list":   {Method: "GET", Path: "/ssf/configuration"},
	} {
		if r := h.Handle(req); r.Status != 500 {
			t.Errorf("%s: %d %v", name, r.Status, r.Body)
		}
	}
}

func TestP8xSsfStoreFailuresOnMoreRoutes(t *testing.T) {
	sub := map[string]any{"stream_id": "s1", "subject": map[string]any{"format": "opaque", "id": "u1"}}
	vq := map[string]any{"stream_id": "s1"}
	for _, c := range []struct {
		name   string
		getErr bool
		putErr bool
		req    SsfRequest
	}{
		{"add subject get", true, false, SsfRequest{Method: "POST", Path: "/ssf/add_subject", Body: sub}},
		{"verification get", true, false, SsfRequest{Method: "POST", Path: "/ssf/verification", Body: vq}},
		{"patch put", false, true, SsfRequest{Method: "PATCH", Path: "/ssf/configuration", Body: vq}},
		{"verification without a signing key", false, false, SsfRequest{Method: "POST", Path: "/ssf/verification", Body: vq}},
	} {
		st := &l4FailStore{MemoryStreamStore: NewMemoryStreamStore()}
		h := l4SsfHandler(t, st)
		st.getErr, st.putErr = c.getErr, c.putErr
		if r := h.Handle(c.req); r.Status != 500 {
			t.Errorf("%s: status %d %v", c.name, r.Status, r.Body)
		}
	}
}

func TestP8xSsfPatchUnencodableStoredMemberIs500(t *testing.T) {
	st := &l4FailStore{MemoryStreamStore: NewMemoryStreamStore()}
	h := l4SsfHandler(t, st)
	rec := &StreamRecord{Receiver: "r1", Status: "enabled", Subjects: map[string]bool{}, Config: map[string]any{"stream_id": "s2", "iss": make(chan int)}}
	if err := st.MemoryStreamStore.Put("s2", rec); err != nil {
		t.Fatal(err)
	}
	r := h.Handle(SsfRequest{Method: "PATCH", Path: "/ssf/configuration", Body: map[string]any{"stream_id": "s2", "iss": "https://iss"}})
	if r.Status != 500 {
		t.Fatalf("got %d %v", r.Status, r.Body)
	}
}
