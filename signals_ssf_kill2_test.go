package pca

import (
	"strings"
	"testing"
)

func l4bSsfHandler(issuer string, store StreamStore, deliver func(*StreamRecord, string) error) *SsfManagement {
	return SsfManagementHandler(SsfManageOptions{Store: store, Issuer: issuer, EventsSupported: []string{"e1"},
		PollEndpoint: func(string) string { return "https://x.test/poll" }, SigningKey: make([]byte, 32), Deliver: deliver},
		func(SsfRequest) (*SsfReceiver, error) { return &SsfReceiver{ID: "r1", Aud: "a"}, nil })
}

// Integer-like member names come first, in numeric order, then the rest in code-unit order (JavaScript key order).
func TestL4bSsfSubjectKeyOrdersIndexKeysNumerically(t *testing.T) {
	k := ssfSubjectKey(map[string]any{"format": "opaque", "10": "a", "2": "b", "id": "x"})
	i2, i10, ifmt := strings.Index(k, `"2"`), strings.Index(k, `"10"`), strings.Index(k, `"format"`)
	if i2 < 0 || i10 < 0 || ifmt < 0 || !(i2 < i10 && i10 < ifmt) {
		t.Fatalf("got %s", k)
	}
}

// A created stream whose config has exactly one problem is still refused.
func TestL4bSsfCreateRefusesASingleConfigProblem(t *testing.T) {
	h := l4bSsfHandler("", NewMemoryStreamStore(), nil)
	r := h.Handle(SsfRequest{Method: "POST", Path: "/ssf/configuration", Body: map[string]any{}})
	body, _ := r.Body.(map[string]any)
	if r.Status != 400 || body["description"] != "iss is required" {
		t.Fatalf("got %d %v", r.Status, r.Body)
	}
}

// Without an IssuedAt hook the verification handler reads the wall clock and still delivers the SET.
func TestL4bSsfVerificationWithoutIssuedAtHook(t *testing.T) {
	st := NewMemoryStreamStore()
	rec := &StreamRecord{Receiver: "r1", Status: "enabled", Subjects: map[string]bool{}, Config: map[string]any{"stream_id": "s1", "iss": "https://iss", "aud": "a",
		"events_supported": []any{"e1"}, "events_delivered": []any{"e1"}, "delivery": map[string]any{"method": DeliveryPush, "endpoint_url": "https://x.test/y"}}}
	if err := st.Put("s1", rec); err != nil {
		t.Fatal(err)
	}
	var got string
	h := l4bSsfHandler("https://iss", st, func(_ *StreamRecord, set string) error { got = set; return nil })
	r := h.Handle(SsfRequest{Method: "POST", Path: "/ssf/verification", Body: map[string]any{"stream_id": "s1"}})
	if r.Status != 204 || got == "" {
		t.Fatalf("got %d %v set=%q", r.Status, r.Body, got)
	}
}
