package pca

import (
	"encoding/base64"
	"math"
	"strings"
	"testing"
)

func isaDigest() string { return base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }

func isaLabels() map[string]any {
	d := isaDigest()
	return map[string]any{"v": 1.0, "kind": "pca-labels", "site": "s", "session": d, "response_digest": d,
		"fields": map[string]any{"a": map[string]any{"class": "pii", "value_digest": d}}, "issued_at": 0.0, "kid": "k", "sig": "x"}
}

func isaFact() map[string]any {
	return map[string]any{"v": 1.0, "kind": "pca-fact", "name": "n", "subject": "s", "value": 5.0, "t_obs": 0.0, "oracle": "o", "sig": "x"}
}

func TestIntentSurfaceKillLabelsWire(t *testing.T) {
	if r := labelsWireReason(isaLabels()); r != "" {
		t.Fatalf("a well formed receipt: %q", r)
	}
	l := isaLabels()
	l["zzz"] = 1.0
	if r := labelsWireReason(l); r != "unknown member 'labels.zzz'" {
		t.Errorf("extra member: %q", r)
	}
	for name, mut := range map[string]func(m map[string]any){
		"version": func(m map[string]any) { m["v"] = 2.0 },
		"kind":    func(m map[string]any) { m["kind"] = "pca-fact" },
	} {
		l := isaLabels()
		mut(l)
		if r := labelsWireReason(l); r != `label receipt must be {v: 1, kind: "pca-labels"}` {
			t.Errorf("%s: %q", name, r)
		}
	}
	l = isaLabels()
	l["kid"] = strings.Repeat("k", 64)
	if r := labelsWireReason(l); r != "" {
		t.Errorf("a 64-byte kid is allowed: %q", r)
	}
	l["kid"] = strings.Repeat("k", 65)
	if r := labelsWireReason(l); r != "'labels.kid' must be a non-empty string (<= 64 bytes)" {
		t.Errorf("a 65-byte kid: %q", r)
	}
}

func TestIntentSurfaceKillFactWire(t *testing.T) {
	if r := factWireReason(isaFact()); r != "" {
		t.Fatalf("a well formed fact: %q", r)
	}
	if r := factWireReason("x"); r != "fact must be an object" {
		t.Errorf("non-object: %q", r)
	}
	f := isaFact()
	f["zzz"] = 1.0
	if r := factWireReason(f); r != "unknown member 'fact.zzz'" {
		t.Errorf("extra member: %q", r)
	}
	f = isaFact()
	f["name"] = "Bad"
	if r := factWireReason(f); r != "'fact.name' must match ^[a-z][a-z0-9_]{0,63}$" {
		t.Errorf("bad name: %q", r)
	}
	f = isaFact()
	f["subject"] = strings.Repeat("a", 256)
	f["value"] = strings.Repeat("v", 256)
	if r := factWireReason(f); r != "" {
		t.Errorf("256-byte subject and value are allowed: %q", r)
	}
	f["subject"] = strings.Repeat("a", 257)
	if r := factWireReason(f); r != "'fact.subject' must be a non-empty string (<= 256 bytes)" {
		t.Errorf("257-byte subject: %q", r)
	}
	f["subject"] = "s"
	f["value"] = strings.Repeat("v", 257)
	if r := factWireReason(f); r != "'fact.value' must be a safe integer or a non-empty string (<= 256 bytes)" {
		t.Errorf("257-byte value: %q", r)
	}
	f = isaFact()
	f["oracle"] = ""
	if r := factWireReason(f); r != "'fact.oracle' must be a non-empty string (<= 64 bytes)" {
		t.Errorf("empty oracle: %q", r)
	}
}

func TestIntentSurfaceKillVerifyLabelsPinsSiteAndKid(t *testing.T) {
	kp := grantsKP("isa-labels")
	d := isaDigest()
	rec, err := SignLabels(map[string]any{"site": "s", "session": d, "response_digest": d,
		"fields": map[string]any{"a": map[string]any{"class": "pii", "value_digest": d}}, "issued_at": 0.0, "kid": "k"}, kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := VerifyLabels(rec, []any{map[string]any{"site": "s", "kid": "k", "pk": kp.Public}}); r != "" {
		t.Fatalf("the pinned key verifies: %q", r)
	}
	want := "no pinned label key for site 's' kid 'k'"
	if r := VerifyLabels(rec, []any{map[string]any{"site": "other", "kid": "k", "pk": kp.Public}}); r != want {
		t.Errorf("a key pinned for another site: %q", r)
	}
	if r := VerifyLabels(rec, []any{map[string]any{"site": "s", "kid": "other", "pk": kp.Public}}); r != want {
		t.Errorf("a key pinned under another kid: %q", r)
	}
}

func TestIntentSurfaceKillSignersRequireAKey(t *testing.T) {
	if _, err := SignAccReceipt(map[string]any{}, nil, nil); err == nil || err.Error() != "signAccReceipt: a key is required" {
		t.Errorf("SignAccReceipt: %v", err)
	}
	if _, err := SignClassifierVerdict(map[string]any{}, nil, nil); err == nil || err.Error() != "signClassifierVerdict: a key is required" {
		t.Errorf("SignClassifierVerdict: %v", err)
	}
	if _, err := SignJudgeVerdict(nil, map[string]any{}, nil); err == nil || err.Error() != "signJudgeVerdict: a key is required" {
		t.Errorf("SignJudgeVerdict: %v", err)
	}
}

func TestIntentSurfaceKillSequencerKeySetErrorsPassThrough(t *testing.T) {
	kp := grantsKP("isa-seq")
	_, err := SignSequencerKeySet(map[string]any{"keys": make(chan int)}, kp, nil)
	if err == nil || strings.HasPrefix(err.Error(), "signSequencerKeySet:") {
		t.Errorf("an unserialisable body is refused as is: %v", err)
	}
	_, err = SignSequencerKeySet(map[string]any{}, kp, &SuiteOpts{Alg: "ml-dsa-65"})
	if err == nil || err.Error() != "ml-dsa-65 needs a post-quantum key pair" {
		t.Errorf("a suite without its pq key: %v", err)
	}
}

func TestIntentSurfaceKillJudgeSuiteChecks(t *testing.T) {
	kp := grantsKP("isa-judge")
	v := map[string]any{"actionDigest": "a", "goalCommitment": "g", "faithful": true, "score": 0.9}
	if _, err := SignJudgeVerdict(kp, v, &SuiteOpts{Alg: "nope"}); err == nil || err.Error() != `signJudgeVerdict: unknown signature alg "nope"` {
		t.Errorf("unknown alg: %v", err)
	}
	if _, err := SignJudgeVerdict(kp, v, &SuiteOpts{Alg: "ml-dsa-65"}); err == nil || err.Error() != "signJudgeVerdict: ml-dsa-65 needs a post-quantum key pair" {
		t.Errorf("missing pq key: %v", err)
	}
	bad := map[string]any{"actionDigest": "a", "goalCommitment": math.NaN(), "faithful": true, "score": 0.9}
	if _, err := SignJudgeVerdict(kp, bad, nil); err == nil || err.Error() != "signJudgeVerdict: the verdict is not canonicalizable" {
		t.Errorf("non canonical verdict: %v", err)
	}
}

func TestIntentSurfaceKillSemanticVerifierHook(t *testing.T) {
	kp := grantsKP("isa-semantic")
	// no goal and no verdict sources: fail closed rather than panic
	hook := CreateSemanticVerifier(SemanticVerifierOpts{JudgeKeys: []string{kp.Public}, K: 1})
	if r := hook(map[string]any{}); !r.Enforced || r.OK || r.Reason != "no semantic ensemble available for this action (fail-closed)" {
		t.Errorf("no sources: %+v", r)
	}
	// an overriding action digest is the one the verdicts must bind to
	v, err := SignJudgeVerdict(kp, map[string]any{"actionDigest": "D", "goalCommitment": "g", "faithful": true, "score": 0.9}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hook = CreateSemanticVerifier(SemanticVerifierOpts{JudgeKeys: []string{kp.Public}, K: 1,
		Verdicts:       func(map[string]any) ([]any, bool) { return []any{v}, true },
		GoalCommitment: func(map[string]any) (string, bool) { return "g", true },
		ActionDigest:   func(map[string]any) string { return "D" }})
	if r := hook(map[string]any{}); !r.OK {
		t.Errorf("the overriding digest: %+v", r)
	}
	// an action that cannot be hashed is a denial with the generic reason
	hook = CreateSemanticVerifier(SemanticVerifierOpts{JudgeKeys: []string{kp.Public}, K: 1,
		Verdicts:       func(map[string]any) ([]any, bool) { return []any{}, true },
		GoalCommitment: func(map[string]any) (string, bool) { return "g", true }})
	r := hook(map[string]any{"pcactn": map[string]any{"action": map[string]any{"x": math.NaN()}}})
	if !r.Enforced || r.OK || r.Reason != "semantic threshold not met" {
		t.Errorf("an unhashable action: %+v", r)
	}
}

func TestIntentSurfaceKillNumOrNaN(t *testing.T) {
	if !math.IsNaN(ixNumOrNaN("x")) || ixNumOrNaN(3.0) != 3 {
		t.Fatal("ixNumOrNaN")
	}
}
