package pca

import (
	"math"
	"strings"
	"testing"
)

type evKillOnce struct {
	key           string
	retain, nowMs int64
	first         bool
}

func (o *evKillOnce) ConsumeOnce(key string, retain, now int64) (bool, error) {
	o.key, o.retain, o.nowMs = key, retain, now
	return o.first, nil
}

func evKillEvent(t *testing.T) (StepUpEvent, string) {
	t.Helper()
	e, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1000, GrantRef: "g", Verb: "v", Resource: "r", Tier: 2})
	if err != nil {
		t.Fatal(err)
	}
	s, err := SerializeEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	return e, s
}

func TestEventsKillBuildAndSerializeRefuseNonFiniteTimes(t *testing.T) {
	for _, at := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: at, Tier: 2}); err == nil {
			t.Errorf("build accepted at=%v", at)
		}
		if _, err := SerializeEvent(StepUpEvent{Type: "step_up.created", At: at, Tier: 2, ID: "x"}); err == nil {
			t.Errorf("serialize accepted at=%v", at)
		}
	}
	bad := "\xff"
	if _, err := SerializeEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 2, ID: "x", Actor: &bad}); err == nil {
		t.Error("serialize accepted an actor that is not UTF-8")
	}
	if _, err := SerializeEvent(StepUpEvent{Type: "step_up.created", At: 1, Tier: 2, ID: "x", GrantRef: bad}); err == nil {
		t.Error("serialize accepted a grant_ref that is not UTF-8")
	}
}

func TestEventsKillSignatureHeaderBounds(t *testing.T) {
	pad := func(n int) string { return "t=1,v1=" + strings.Repeat("a", n-len("t=1,v1=")) }
	if tt, v1, ok := parseSignatureHeader(pad(2048)); !ok || tt != 1 || len(v1) != 1 {
		t.Errorf("a 2048-unit header must parse: %v %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader(pad(2049)); ok || tt != 0 || v1 != nil {
		t.Errorf("a 2049-unit header must not: %v %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader("t=abc,v1=aa"); ok || tt != 0 || v1 != nil {
		t.Errorf("a non-numeric t: %v %v %v", tt, v1, ok)
	}
	if _, _, ok := parseSignatureHeader("t=1,t=2,v1=aa"); ok {
		t.Error("conflicting timestamps accepted")
	}
	if tt, v1, ok := parseSignatureHeader("t=7,t=7,v1=aa,v1=bb"); !ok || tt != 7 || len(v1) != 2 {
		t.Errorf("repeated equal timestamp: %v %v %v", tt, v1, ok)
	}
}

func TestEventsKillSignWebhookDefaultsToNow(t *testing.T) {
	h, err := SignWebhook(make([]byte, 16), "payload", nil)
	if err != nil || !strings.HasPrefix(h, "t=") || !strings.Contains(h, ",v1=") {
		t.Fatalf("%q %v", h, err)
	}
	ts := int64(1234)
	h2, err := SignWebhook(make([]byte, 16), "payload", &ts)
	if err != nil || !strings.HasPrefix(h2, "t=1234,v1=") {
		t.Errorf("explicit timestamp: %q %v", h2, err)
	}
}

func TestEventsKillDeliveryRetainsUntilTheToleranceEnds(t *testing.T) {
	secret := make([]byte, 16)
	_, payload := evKillEvent(t)
	ts := int64(1000)
	header, err := SignWebhook(secret, payload, &ts)
	if err != nil {
		t.Fatal(err)
	}
	once := &evKillOnce{first: true}
	now := 1100.0
	v := VerifyDelivery(secret, payload, header, once, WebhookVerifyOptions{Now: &now})
	if !v.OK {
		t.Fatalf("verdict %+v", v)
	}
	if once.retain != (1000+300)*1000+1 || once.nowMs != 1100*1000 {
		t.Errorf("retain %d now %d", once.retain, once.nowMs)
	}
	tol := 200.0
	once.first = true
	VerifyDelivery(secret, payload, header, once, WebhookVerifyOptions{Now: &now, ToleranceSec: &tol})
	if once.retain != (1000+200)*1000+1 {
		t.Errorf("retain with a custom tolerance: %d", once.retain)
	}
	once.first = false
	if v := VerifyDelivery(secret, payload, header, once, WebhookVerifyOptions{Now: &now}); v.OK || v.Reason != "replayed delivery" {
		t.Errorf("replay: %+v", v)
	}
}

func TestEventsKillReplayKeyRefusesBrokenUtf8(t *testing.T) {
	k, err := ReplayKey("ns", "\xff")
	if err == nil || k != "" || err.Error() != "replayKey: every part must be a well-formed string" {
		t.Errorf("part: %q %v", k, err)
	}
	if k, err := ReplayKey("n\xffs", "a"); err == nil || k != "" {
		t.Errorf("namespace: %q %v", k, err)
	}
	if k, err := ReplayKey("ns", "a"); err != nil || !strings.HasPrefix(k, "ns:") {
		t.Errorf("valid: %q %v", k, err)
	}
}

func TestEventsKillParseJSONLastWins(t *testing.T) {
	v, err := parseJSONLastWins(`{"a":1,"a":2}`)
	m, _ := v.(map[string]any)
	if err != nil || m == nil || jsNumberString(func() float64 { f, _ := jsNum(m["a"]); return f }()) != "2" {
		t.Errorf("last wins: %v %v", v, err)
	}
	if v, err := parseJSONLastWins(`{"a":`); err == nil || v != nil {
		t.Errorf("truncated: %v %v", v, err)
	}
	if v, err := parseJSONLastWins(`{"a":1} {"b":2}`); err == nil || v != nil || err.Error() != "trailing data" {
		t.Errorf("trailing: %v %v", v, err)
	}
}
