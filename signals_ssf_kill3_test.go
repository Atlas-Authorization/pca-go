package pca

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestK1xSsfVerificationSetReadsTheWallClock(t *testing.T) {
	streams := map[string]*VerificationStream{"s1": {Config: map[string]any{"stream_id": "s1", "iss": "https://iss", "aud": "a"}}}
	out, err := HandleVerificationRequest(streams, map[string]any{"stream_id": "s1"}, 1000, make([]byte, 32))
	if err != nil || out.Status != 204 {
		t.Fatalf("got %+v %v", out, err)
	}
	parts := strings.Split(out.SET, ".")
	if len(parts) != 3 {
		t.Fatalf("set: %q", out.SET)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var pl map[string]any
	if err := json.Unmarshal(raw, &pl); err != nil {
		t.Fatal(err)
	}
	iat, _ := pl["iat"].(float64)
	if d := float64(time.Now().Unix()) - iat; d < -600 || d > 600 {
		t.Fatalf("iat %v is not the wall clock", iat)
	}
}

func TestK1xSsfPollQueueZeroValueAndReEnqueue(t *testing.T) {
	q := &PollQueue{}
	q.Enqueue("j1", "a")
	q.Enqueue("j1", "b")
	q.Enqueue("j2", "c")
	out, err := q.Poll(map[string]any{"maxEvents": float64(2)})
	if err != nil {
		t.Fatal(err)
	}
	sets, _ := out["sets"].(map[string]any)
	if len(sets) != 2 || sets["j1"] != "b" || sets["j2"] != "c" {
		t.Fatalf("got %v", out)
	}
	if _, more := out["moreAvailable"]; more {
		t.Fatalf("nothing is left: %v", out)
	}
}

func TestK1xSsfPushResponseAcceptsAValueAndAPointer(t *testing.T) {
	ok := ReceiveSETResult{OK: true, Parsed: &ParsedSET{}}
	for name, r := range map[string]any{"value": ok, "pointer": &ok} {
		got, err := PushResponse(r)
		if err != nil || got["status"] != 202 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	bad := ReceiveSETResult{Code: "malformed", Reason: "x"}
	for name, r := range map[string]any{"value": bad, "pointer": &bad} {
		got, err := PushResponse(r)
		if err != nil || got["status"] != 400 {
			t.Errorf("%s refusal: %v %v", name, got, err)
		}
	}
}

func TestK1xSsfRecordCloneIsDeep(t *testing.T) {
	lv := 5.0
	r := &StreamRecord{Receiver: "r1", Subjects: map[string]bool{"s": true}, LastVerification: &lv,
		Config: map[string]any{"events_delivered": []any{"e1"}}}
	c := r.Clone()
	r.Config["events_delivered"].([]any)[0] = "changed"
	lv = 9
	if got := c.Config["events_delivered"].([]any)[0]; got != "e1" {
		t.Errorf("config list is shared: %v", got)
	}
	if c.LastVerification == nil || *c.LastVerification != 5 || c.LastVerification == r.LastVerification {
		t.Errorf("last verification is shared or lost: %v", c.LastVerification)
	}
	if (&StreamRecord{Subjects: map[string]bool{}}).Clone().LastVerification != nil {
		t.Error("an unset last verification stays unset")
	}
}

func TestK1xSsfPatchDeliveryIsApplied(t *testing.T) {
	h := l4SsfHandler(t, &l4FailStore{MemoryStreamStore: NewMemoryStreamStore()})
	r := h.Handle(SsfRequest{Method: "PATCH", Path: "/ssf/configuration", Body: map[string]any{"stream_id": "s1",
		"delivery": map[string]any{"method": DeliveryPush, "endpoint_url": "https://x.test/new"}}})
	if r.Status != 200 {
		t.Fatalf("got %d %v", r.Status, r.Body)
	}
	cfg, _ := r.Body.(map[string]any)
	if d, _ := cfg["delivery"].(map[string]any); d["endpoint_url"] != "https://x.test/new" {
		t.Fatalf("delivery: %v", cfg["delivery"])
	}
}
