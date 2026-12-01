package pca

import (
	"math"
	"strings"
	"testing"
)

// grants_sign.go grantsNum: a NaN or either infinity is null.
func TestN1xGrantsNum(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := grantsNum(f); got != nil {
			t.Errorf("%v: %v", f, got)
		}
	}
	if got := grantsNum(1.5); got != jsNumber(1.5) {
		t.Errorf("1.5: %v", got)
	}
}

// grants_sign.go grantsGet: an array is indexed by its decimal position.
func TestN1xGrantsGetArrayIndex(t *testing.T) {
	l := []any{"a", "b", "c"}
	if v, ok := grantsGet(l, "1"); !ok || v != "b" {
		t.Errorf("1: %v %v", v, ok)
	}
	if v, ok := grantsGet(l, "0"); !ok || v != "a" {
		t.Errorf("0: %v %v", v, ok)
	}
	if v, ok := grantsGet(map[string]any{"k": 2.0}, "k"); !ok || v != 2.0 {
		t.Errorf("map: %v %v", v, ok)
	}
}

// grants_sign.go GrantsVerifyBody: a body outside the strict profile never verifies, even under a signature over the bare domain.
func TestN1xGrantsVerifyBodyUncanonicalBody(t *testing.T) {
	kp := grantsKP("n1x-verify")
	const domain = "n1x-domain/"
	bare := B64u(kp.Sign([]byte(domain)))
	if GrantsVerifyBody(domain, map[string]any{"x": "\xed\xa0\x80"}, kp.Public, bare) {
		t.Fatal("an uncanonicalizable body verified")
	}
	sig, err := GrantsSignBody(domain, map[string]any{"x": "ok"}, kp)
	if err != nil || !GrantsVerifyBody(domain, map[string]any{"x": "ok"}, kp.Public, sig) {
		t.Fatalf("control: %v", err)
	}
}

// grants_sign.go grantsShadowError: a shadow holds 1 to 16 entries.
func TestN1xGrantsShadowCount(t *testing.T) {
	mk := func(n int) map[string]any {
		l := make([]any, n)
		for i := range l {
			l[i] = strings.Repeat("x", i+1)
		}
		return map[string]any{"shadow": l}
	}
	if e := grantsShadowError(mk(16)); e != "" {
		t.Errorf("16 entries: %q", e)
	}
	if e := grantsShadowError(mk(17)); e != "bad shadow" {
		t.Errorf("17 entries: %q", e)
	}
	if e := grantsShadowError(mk(1)); e != "" {
		t.Errorf("1 entry: %q", e)
	}
}

// grants_sign.go DecisionLog.Head: a time outside the strict profile is an error, not an unsigned head.
func TestN1xDecisionLogHeadRefusesUncanonicalTime(t *testing.T) {
	l := NewDecisionLog(grantsKP("n1x-log"), nil)
	if _, err := l.Append(map[string]any{"decision": "allow"}); err != nil {
		t.Fatal(err)
	}
	if h, err := l.Head("\xed\xa0\x80"); err == nil || h != nil {
		t.Fatalf("%v %v", h, err)
	}
	if h, err := l.Head(jsNumber(5)); err != nil || h["sig"] == nil {
		t.Fatalf("control: %v %v", h, err)
	}
}

// grants_sign.go minInt64.
func TestN1xMinInt64(t *testing.T) {
	if minInt64(3, 5) != 3 || minInt64(5, 3) != 3 || minInt64(4, 4) != 4 {
		t.Fatal("minInt64")
	}
}

// grants_sign.go SemanticDiff: an absent decision is omitted from the change, on either side.
func TestN1xSemanticDiffOmitsAbsentSides(t *testing.T) {
	cases := []map[string]any{{"action_digest": "d1", "input": "i"}}
	out := SemanticDiff(cases, func(any) any { return nil }, func(any) any { return "allow" })
	if len(out) != 1 {
		t.Fatalf("%v", out)
	}
	if _, has := out[0]["before"]; has || out[0]["after"] != "allow" {
		t.Errorf("before absent: %v", out[0])
	}
	out = SemanticDiff(cases, func(any) any { return "allow" }, func(any) any { return nil })
	if len(out) != 1 {
		t.Fatalf("%v", out)
	}
	if _, has := out[0]["after"]; has || out[0]["before"] != "allow" {
		t.Errorf("after absent: %v", out[0])
	}
}

// grants_sign.go grantsSignFreshAt: the policy digest is at most 128 characters.
func TestN1xSignFreshAtDigestLength(t *testing.T) {
	kp := grantsKP("n1x-fresh")
	state := func(d string) map[string]any {
		return map[string]any{"revocation_epoch": jsNumber(0), "ledger_tree_size": jsNumber(0), "budget_version": jsNumber(0),
			"policy_revision": jsNumber(1), "policy_digest": d}
	}
	if _, err := grantsSignFreshAt(kp, "scope", state(strings.Repeat("d", 128)), jsNumber(5)); err != nil {
		t.Errorf("128 characters: %v", err)
	}
	if _, err := grantsSignFreshAt(kp, "scope", state(strings.Repeat("d", 129)), jsNumber(5)); err == nil {
		t.Error("129 characters accepted")
	}
}
