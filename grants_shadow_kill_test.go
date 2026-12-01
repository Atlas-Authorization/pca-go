package pca

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// shadowKillDiff is a diff signed by k over exactly the diff keys, after mutate has edited the body.
func shadowKillDiff(t *testing.T, k *KeyPair, mutate func(m map[string]any)) map[string]any {
	t.Helper()
	m := map[string]any{"v": json.Number("1"), "shadow_digest": "sd", "enforced_digest": "ed", "action_digest": "ad",
		"enforced": "deny", "shadow": "allow", "widening": true, "at": json.Number("5"), "signer": k.Public}
	if mutate != nil {
		mutate(m)
	}
	sig, err := signBody(k, shadowDiffDomain, m)
	if err != nil {
		t.Fatal(err)
	}
	m["sig"] = sig
	return m
}

func TestShadowKillRunShadowKeepsGoingAfterAFailingCandidate(t *testing.T) {
	enforced := func(any) (any, error) { return "deny", nil }
	bad := ShadowCandidate{Digest: "bad", Decide: func(any) (any, error) { return nil, errors.New("boom") }}
	good := ShadowCandidate{Digest: "good", Decide: func(any) (any, error) { return "allow", nil }}
	_, out, err := RunShadow(map[string]any{}, enforced, []ShadowCandidate{bad, good})
	if err != nil || len(out) != 2 || out[0]["decision"] != "error" || out[1]["digest"] != "good" || out[1]["widening"] != true {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestShadowKillVerifyShadowDiffFields(t *testing.T) {
	k := grantsKP("shadow-kill")
	long := strings.Repeat("a", 129)
	max := strings.Repeat("a", 128)
	if !VerifyShadowDiff(shadowKillDiff(t, k, nil)) {
		t.Fatal("a well formed signed diff verifies")
	}
	for _, f := range []string{"shadow_digest", "enforced_digest", "action_digest"} {
		if !VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m[f] = max })) {
			t.Fatalf("%s of 128 characters is allowed", f)
		}
		if VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m[f] = long })) {
			t.Fatalf("%s of 129 characters is refused", f)
		}
	}
	if VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m["v"] = json.Number("2") })) {
		t.Fatal("version 2 is refused")
	}
	if VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m["at"] = json.Number("-1") })) {
		t.Fatal("a negative time is refused")
	}
	if VerifyShadowDiff(shadowKillDiff(t, k, func(m map[string]any) { m["at"] = json.Number("1.5") })) {
		t.Fatal("a fractional time is refused")
	}
	same := shadowKillDiff(t, k, func(m map[string]any) { m["shadow"] = "deny"; m["widening"] = false })
	if VerifyShadowDiff(same) {
		t.Fatal("a diff whose decisions are equal is refused")
	}
	wrong := shadowKillDiff(t, k, func(m map[string]any) { m["widening"] = false })
	if VerifyShadowDiff(wrong) {
		t.Fatal("a widening flag that disagrees with the ranks is refused")
	}
}

func TestShadowKillWideningExplanationFields(t *testing.T) {
	k := grantsKP("shadow-kill")
	long := strings.Repeat("a", 129)
	max := strings.Repeat("a", 128)
	mk := func(f, v string) map[string]any {
		e := map[string]any{"shadow_digest": "sd", "action_digest": "ad", "reason_digest": "rd"}
		if f != "" {
			e[f] = v
		}
		out, err := SignWideningExplanation(k, e)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !grantsVerifyExplanation(mk("", "")) {
		t.Fatal("a well formed explanation verifies")
	}
	for _, f := range []string{"shadow_digest", "action_digest", "reason_digest"} {
		if !grantsVerifyExplanation(mk(f, max)) {
			t.Fatalf("%s of 128 characters is allowed", f)
		}
		if grantsVerifyExplanation(mk(f, long)) {
			t.Fatalf("%s of 129 characters is refused", f)
		}
	}
}

func TestShadowKillPromotionApprovalFields(t *testing.T) {
	k := grantsKP("shadow-kill")
	long := strings.Repeat("a", 129)
	max := strings.Repeat("a", 128)
	mk := func(f string, v any) map[string]any {
		a := map[string]any{"shadow_digest": "sd", "enforced_digest": "ed", "at": json.Number("5")}
		if f != "" {
			a[f] = v
		}
		out, err := SignPromotionApproval(k, a)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !grantsVerifyApproval(mk("", nil)) {
		t.Fatal("a well formed approval verifies")
	}
	for _, f := range []string{"shadow_digest", "enforced_digest"} {
		if !grantsVerifyApproval(mk(f, max)) {
			t.Fatalf("%s of 128 characters is allowed", f)
		}
		if grantsVerifyApproval(mk(f, long)) {
			t.Fatalf("%s of 129 characters is refused", f)
		}
	}
	if grantsVerifyApproval(mk("v", json.Number("2"))) {
		t.Fatal("version 2 is refused")
	}
	if grantsVerifyApproval(mk("at", json.Number("-1"))) {
		t.Fatal("a negative time is refused")
	}
}

func TestShadowKillPromotionGateIgnoresMalformedExplanations(t *testing.T) {
	log := NewShadowLog(grantsKP("shadow-kill"))
	if _, err := log.Observe("ed", "ad", "deny", map[string]any{"digest": "sd", "decision": "deny", "diverged": false}, json.Number("5")); err != nil {
		t.Fatal(err)
	}
	res := PromotionGate(log, map[string]any{"shadow_digest": "sd", "enforced_digest": "ed", "minSamples": json.Number("1"),
		"principals": []any{}, "surface": "equal", "explanations": []any{"junk", map[string]any{"v": json.Number("1")}}})
	if res["ok"] != true {
		t.Fatalf("got %v", res)
	}
}
