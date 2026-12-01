package pca

import (
	"errors"
	"testing"
)

func TestL4SsfJsWhitespaceBlockBounds(t *testing.T) {
	for r, want := range map[rune]bool{0x1fff: false, 0x2000: true, 0x200a: true, 0x200b: false} {
		if got := jsWhitespace(r); got != want {
			t.Fatalf("U+%04X: got %v", r, got)
		}
	}
}

func TestL4SsfNonNegSafeIntLimit(t *testing.T) {
	if !nonNegSafeInt(float64(9007199254740991)) {
		t.Fatal("2^53-1 is a safe integer")
	}
	if nonNegSafeInt(float64(9007199254740992)) {
		t.Fatal("2^53 is not")
	}
}

func TestL4SsfVerificationStateIsValidAtItsExactExpiry(t *testing.T) {
	h := NewStreamHealth(map[string]any{}, &StreamHealthOptions{VerifyTimeoutSec: 10})
	state := h.RequestVerification(100)
	if state == "" {
		t.Fatal("a state is issued")
	}
	if !h.AckVerification(state, 110) {
		t.Fatal("a state acked at the very second it expires is still valid")
	}
}

func TestL4SsfRecordCloneOwnsItsEventsRequested(t *testing.T) {
	r := &StreamRecord{EventsRequested: []string{"a"}}
	c := r.Clone()
	c.EventsRequested[0] = "b"
	if r.EventsRequested[0] != "a" {
		t.Fatal("the clone shares the slice")
	}
}

func TestL4SsfStreamEntryMarshalFailure(t *testing.T) {
	e := StreamEntry{ID: "s", Record: &StreamRecord{Config: map[string]any{"x": make(chan int)}}}
	if b, err := e.MarshalJSON(); err == nil {
		t.Fatalf("an unencodable record is an error: %s", b)
	}
}

func TestL4SsfSlice16SurrogateHandling(t *testing.T) {
	const hiGrin, loGrin = "\xed\xa0\xbd", "\xed\xb8\x80" // U+D83D, U+DE00
	for _, c := range []struct{ name, in string; n int; want string }{
		{"a pair that fits", "\U0001F600x", 2, "\U0001F600"},
		{"a pair cut in half keeps the lone high surrogate", "\U0001F600", 1, hiGrin},
		{"a high surrogate before a plain unit stays lone", hiGrin + "XY", 2, hiGrin + "X"},
		{"a high surrogate before a unit above the low range stays lone", hiGrin + "x", 2, hiGrin + ""},
		{"two low surrogates stay lone", loGrin + loGrin + "x", 2, loGrin + loGrin},
		{"the lowest low surrogate twice stays lone", "\xed\xb0\x80\xed\xb0\x80x", 2, "\xed\xb0\x80\xed\xb0\x80"},
		{"the highest low surrogate pairs with a high one", hiGrin + "\xed\xbf\xbfx", 2, "\U0001F7FF"},
		{"a low surrogate at the start is never half of a pair", "\xed\xb0\x80\xed\xb0\x80\xed\xb0\x80", 2, "\xed\xb0\x80\xed\xb0\x80"},
	} {
		if got := sigSlice16(c.in, c.n); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

type l4FailStore struct {
	*MemoryStreamStore
	getErr, putErr bool
}

func (f *l4FailStore) Get(id string) (*StreamRecord, error) {
	if f.getErr {
		return nil, errors.New("get failed")
	}
	return f.MemoryStreamStore.Get(id)
}

func (f *l4FailStore) Put(id string, r *StreamRecord) error {
	if f.putErr {
		return errors.New("put failed")
	}
	return f.MemoryStreamStore.Put(id, r)
}

func l4SsfHandler(t *testing.T, st *l4FailStore) *SsfManagement {
	t.Helper()
	rec := &StreamRecord{Receiver: "r1", Status: "enabled", Subjects: map[string]bool{}, Config: map[string]any{"stream_id": "s1", "iss": "https://iss", "aud": "a",
		"events_supported": []any{"e1"}, "events_delivered": []any{"e1"}, "delivery": map[string]any{"method": DeliveryPush, "endpoint_url": "https://x.test/y"}}}
	if err := st.MemoryStreamStore.Put("s1", rec); err != nil {
		t.Fatal(err)
	}
	return SsfManagementHandler(SsfManageOptions{Store: st, Issuer: "https://iss", EventsSupported: []string{"e1"},
		PollEndpoint: func(string) string { return "https://x.test/poll" }},
		func(SsfRequest) (*SsfReceiver, error) { return &SsfReceiver{ID: "r1", Aud: "a"}, nil })
}

func TestL4SsfStoreFailuresAre500s(t *testing.T) {
	q := map[string]any{"stream_id": "s1"}
	body := map[string]any{"stream_id": "s1"}
	for _, c := range []struct {
		name   string
		getErr bool
		putErr bool
		req    SsfRequest
	}{
		{"get configuration", true, false, SsfRequest{Method: "GET", Path: "/ssf/configuration", Query: q}},
		{"delete configuration", true, false, SsfRequest{Method: "DELETE", Path: "/ssf/configuration", Query: q}},
		{"patch configuration", true, false, SsfRequest{Method: "PATCH", Path: "/ssf/configuration", Body: body}},
		{"get status", true, false, SsfRequest{Method: "GET", Path: "/ssf/status", Query: q}},
		{"post status", true, false, SsfRequest{Method: "POST", Path: "/ssf/status", Body: map[string]any{"stream_id": "s1", "status": "paused"}}},
		{"post status put", false, true, SsfRequest{Method: "POST", Path: "/ssf/status", Body: map[string]any{"stream_id": "s1", "status": "paused"}}},
	} {
		st := &l4FailStore{MemoryStreamStore: NewMemoryStreamStore()}
		h := l4SsfHandler(t, st)
		st.getErr, st.putErr = c.getErr, c.putErr
		if r := h.Handle(c.req); r.Status != 500 {
			t.Errorf("%s: status %d", c.name, r.Status)
		}
	}
}

func TestL4SsfPatchWithoutDeliveryKeepsIt(t *testing.T) {
	h := l4SsfHandler(t, &l4FailStore{MemoryStreamStore: NewMemoryStreamStore()})
	r := h.Handle(SsfRequest{Method: "PATCH", Path: "/ssf/configuration", Body: map[string]any{"stream_id": "s1"}})
	if r.Status != 200 {
		t.Fatalf("got %d %v", r.Status, r.Body)
	}
	cfg, _ := r.Body.(map[string]any)
	if d, _ := cfg["delivery"].(map[string]any); d["method"] != DeliveryPush {
		t.Fatalf("delivery: %v", cfg["delivery"])
	}
}

func TestL4SsfAPanickingAuthenticatorIs500(t *testing.T) {
	h := SsfManagementHandler(SsfManageOptions{Store: NewMemoryStreamStore()}, func(SsfRequest) (*SsfReceiver, error) { panic("boom") })
	if r := h.Handle(SsfRequest{Method: "GET", Path: "/ssf/configuration"}); r.Status != 500 {
		t.Fatalf("got %d", r.Status)
	}
}
