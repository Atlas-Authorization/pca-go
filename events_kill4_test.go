package pca

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"strings"
	"testing"
)

func TestP8xParseSignatureHeaderRefusals(t *testing.T) {
	pad := func(n int) string { return "t=1,v1=" + strings.Repeat("a", n-len("t=1,v1=")) }
	if tt, v1, ok := parseSignatureHeader(pad(2048)); !ok || tt != 1 || len(v1) != 1 {
		t.Errorf("a header at the limit is read: %d %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader(pad(2049)); ok || tt != 0 || v1 != nil {
		t.Errorf("an over-long header is refused: %d %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader("t=1,t=2,v1=aa"); ok || tt != 0 || v1 != nil {
		t.Errorf("conflicting timestamps: %d %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader("t=1,t=1,v1=aa"); !ok || tt != 1 || len(v1) != 1 {
		t.Errorf("a repeated equal timestamp: %d %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader("t=5"); ok || tt != 0 || v1 != nil {
		t.Errorf("no signature: %d %v %v", tt, v1, ok)
	}
	if tt, v1, ok := parseSignatureHeader("v1=aa"); ok || tt != 0 || v1 != nil {
		t.Errorf("no timestamp: %d %v %v", tt, v1, ok)
	}
}

func TestP8xSignWebhookRefusalsReturnEmpty(t *testing.T) {
	good := make([]byte, MinWebhookSecretBytes)
	if s, err := SignWebhook(good[:MinWebhookSecretBytes-1], "p", nil); err == nil || s != "" {
		t.Errorf("short secret: %q %v", s, err)
	}
	for _, ts := range []int64{-1, 1 << 53} {
		ts := ts
		if s, err := SignWebhook(good, "p", &ts); err == nil || s != "" {
			t.Errorf("timestamp %d: %q %v", ts, s, err)
		}
	}
	ok := int64(1<<53 - 1)
	if s, err := SignWebhook(good, "p", &ok); err != nil || !strings.HasPrefix(s, "t=9007199254740991,v1=") {
		t.Errorf("largest timestamp: %q %v", s, err)
	}
}

func TestP8xVerifyWebhookShortSecretNeverVerifies(t *testing.T) {
	short := []byte("short")
	if len(short) >= MinWebhookSecretBytes {
		t.Fatalf("precondition: %d >= %d", len(short), MinWebhookSecretBytes)
	}
	header := "t=100,v1=" + hex.EncodeToString(webhookMAC(short, 100, "p"))
	now := 100.0
	if VerifyWebhook(short, "p", header, WebhookVerifyOptions{Now: &now}) {
		t.Fatal("a secret below the minimum length verifies nothing")
	}
}

func TestP8xSerializeEventRefusesEachBadFieldAlone(t *testing.T) {
	base := StepUpEvent{ID: "i", Type: "t", At: 1, GrantRef: "g", Verb: "v", Resource: "r", Tier: 2}
	if _, err := SerializeEvent(base); err != nil {
		t.Fatalf("base: %v", err)
	}
	for name, mut := range map[string]func(*StepUpEvent){
		"nan":      func(e *StepUpEvent) { e.At = math.NaN() },
		"inf":      func(e *StepUpEvent) { e.At = math.Inf(1) },
		"type":     func(e *StepUpEvent) { e.Type = "\xff" },
		"grantref": func(e *StepUpEvent) { e.GrantRef = "\xff" },
		"verb":     func(e *StepUpEvent) { e.Verb = "\xff" },
		"resource": func(e *StepUpEvent) { e.Resource = "\xff" },
		"id":       func(e *StepUpEvent) { e.ID = "\xff" },
	} {
		e := base
		mut(&e)
		if s, err := SerializeEvent(e); err == nil || s != "" {
			t.Errorf("%s: %q %v", name, s, err)
		}
	}
}

func TestP8xParseEventRefusesAnActorThatIsNotAString(t *testing.T) {
	actor := "alice"
	e, err := BuildStepUpEvent(StepUpEvent{Type: "step_up.created", At: 1, GrantRef: "g", Verb: "v", Resource: "r", Tier: 2, Actor: &actor})
	if err != nil {
		t.Fatal(err)
	}
	text, err := SerializeEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEvent(text); err != nil {
		t.Fatalf("the serialized event parses: %v", err)
	}
	bad := strings.Replace(text, `"actor":"alice"`, `"actor":5`, 1)
	if bad == text {
		t.Fatalf("precondition: actor member not found in %s", text)
	}
	if _, err := ParseEvent(bad); err == nil || err.Error() != "parseEvent: bad actor" {
		t.Fatalf("got %v", err)
	}
}

func TestP8xReplayKeyLengthPrefixIsFourBytes(t *testing.T) {
	h := sha256.New()
	for _, p := range []string{"ns", "a", "bc"} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		h.Write(l[:])
		h.Write([]byte(p))
	}
	want := "ns:" + B64u(h.Sum(nil))
	if got, err := ReplayKey("ns", "a", "bc"); err != nil || got != want {
		t.Fatalf("got %q %v, want %q", got, err, want)
	}
}

func TestP8xParseJSONLastWinsRefusesTrailingData(t *testing.T) {
	if v, err := parseJSONLastWins(`{"a":1,"a":2}`); err != nil || v == nil {
		t.Fatalf("last wins: %v %v", v, err)
	}
	if v, err := parseJSONLastWins(`{"a":1} {"b":2}`); err == nil || v != nil {
		t.Fatalf("trailing data: %v %v", v, err)
	}
}
