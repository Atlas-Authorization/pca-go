package pca

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestN2zShadowRunShadowReturnsTheEnforcedError(t *testing.T) {
	boom := errors.New("enforced down")
	d, out, err := RunShadow(map[string]any{}, func(any) (any, error) { return nil, boom }, []ShadowCandidate{{Digest: "c", Decide: func(any) (any, error) { return "allow", nil }}})
	if err != boom || d != nil || out != nil {
		t.Fatalf("got %v %v %v", d, out, err)
	}
}

func TestN2zShadowVerifyShadowDiffRefusesANonObject(t *testing.T) {
	for _, v := range []any{nil, "x", []any{}, 1.0} {
		if VerifyShadowDiff(v) {
			t.Fatalf("%v accepted", v)
		}
	}
}

func TestN2zShadowExplanationAndApprovalShapes(t *testing.T) {
	k := grantsKP("n2z-shadow")
	for _, v := range []any{nil, "x"} {
		if grantsVerifyExplanation(v) || grantsVerifyApproval(v) {
			t.Fatalf("%v accepted", v)
		}
	}
	e, err := SignWideningExplanation(k, map[string]any{"shadow_digest": "sd", "action_digest": "ad", "reason_digest": "rd", "v": json.Number("2")})
	if err != nil || grantsVerifyExplanation(e) {
		t.Fatalf("an explanation of version 2 is refused: %v", err)
	}
	a, err := SignPromotionApproval(k, map[string]any{"shadow_digest": "sd", "enforced_digest": "ed", "at": json.Number("5"), "v": json.Number("2")})
	if err != nil || grantsVerifyApproval(a) {
		t.Fatalf("an approval of version 2 is refused: %v", err)
	}
}

func TestN2zShadowSigningErrorsAreReturned(t *testing.T) {
	k := grantsKP("n2z-shadow")
	if e, err := SignWideningExplanation(k, map[string]any{"shadow_digest": killLoneSurrogate, "action_digest": "ad", "reason_digest": "rd"}); err == nil || e != nil {
		t.Fatalf("explanation: %v %v", e, err)
	}
	if a, err := SignPromotionApproval(k, map[string]any{"shadow_digest": killLoneSurrogate, "enforced_digest": "ed", "at": json.Number("5")}); err == nil || a != nil {
		t.Fatalf("approval: %v %v", a, err)
	}
	log := NewShadowLog(k)
	diff, err := log.Observe("ed", "ad", killLoneSurrogate, map[string]any{"digest": "sd", "decision": "allow", "diverged": true, "widening": true}, json.Number("5"))
	if err == nil || diff != nil || len(log.Diffs("sd")) != 0 {
		t.Fatalf("observe: %v %v", diff, err)
	}
}

func TestN2zShadowStatsOfAnUnknownCandidate(t *testing.T) {
	log := NewShadowLog(grantsKP("n2z-shadow"))
	if got := log.Stats("never-seen"); got != (ShadowStats{}) {
		t.Fatalf("got %+v", got)
	}
}

// n2zGateLog is a log with one non-diverging observation of the candidate "sd" against "ed".
func n2zGateLog(t *testing.T, k *KeyPair, sd string) *ShadowLog {
	t.Helper()
	log := NewShadowLog(k)
	if _, err := log.Observe("ed", "ad", "deny", map[string]any{"digest": sd, "decision": "deny", "diverged": false}, json.Number("5")); err != nil {
		t.Fatal(err)
	}
	return log
}

func n2zGateOpts(sd string) map[string]any {
	return map[string]any{"shadow_digest": sd, "enforced_digest": "ed", "minSamples": json.Number("1"), "principals": []any{}, "surface": "equal"}
}

func n2zGateCode(res map[string]any) string {
	c, _ := res["code"].(string)
	if res["ok"] == true {
		return "ok"
	}
	return c
}

func TestN2zShadowPromotionGateInputBounds(t *testing.T) {
	k := grantsKP("n2z-shadow")
	max := strings.Repeat("a", 128)
	long := strings.Repeat("a", 129)
	with := func(sd string, mut func(o map[string]any)) string {
		o := n2zGateOpts(sd)
		if mut != nil {
			mut(o)
		}
		return n2zGateCode(PromotionGate(n2zGateLog(t, k, sd), o))
	}
	if got := with("sd", nil); got != "ok" {
		t.Fatalf("baseline: %s", got)
	}
	if got := with(max, nil); got != "ok" {
		t.Fatalf("a 128 character shadow digest: %s", got)
	}
	if got := with("sd", func(o map[string]any) { o["enforced_digest"] = max }); got != "ok" {
		t.Fatalf("a 128 character enforced digest: %s", got)
	}
	for _, s := range []string{"narrower", "equal", "wider", "unknown"} {
		if got := with("sd", func(o map[string]any) { o["surface"] = s }); got == "bad_input" {
			t.Fatalf("surface %s is a known surface", s)
		}
	}
	for label, mut := range map[string]func(o map[string]any){
		"enforced digest too long": func(o map[string]any) { o["enforced_digest"] = long },
		"enforced digest empty":    func(o map[string]any) { o["enforced_digest"] = "" },
		"min samples fractional":   func(o map[string]any) { o["minSamples"] = json.Number("1.5") },
		"min samples zero":         func(o map[string]any) { o["minSamples"] = json.Number("0") },
		"min samples missing":      func(o map[string]any) { delete(o, "minSamples") },
		"principals not a list":    func(o map[string]any) { o["principals"] = "x" },
		"unknown surface":          func(o map[string]any) { o["surface"] = "bogus" },
		"surface missing":          func(o map[string]any) { delete(o, "surface") },
	} {
		if got := with("sd", mut); got != "bad_input" {
			t.Fatalf("%s: %s", label, got)
		}
	}
	if got := n2zGateCode(PromotionGate(n2zGateLog(t, k, long), n2zGateOpts(long))); got != "bad_input" {
		t.Fatalf("a 129 character shadow digest: %s", got)
	}
	if got := with("sd", func(o map[string]any) { o["minSamples"] = json.Number("2") }); got != "too_few_samples" {
		t.Fatalf("one observation of two: %s", got)
	}
}

func TestN2zShadowPromotionGateDiffChecks(t *testing.T) {
	k := grantsKP("n2z-shadow")
	diverged := map[string]any{"digest": "sd", "decision": "deny", "diverged": true, "widening": false}
	opts := func() map[string]any { return n2zGateOpts("sd") }

	// a recorded diff that belongs to another enforced revision
	log := NewShadowLog(k)
	if _, err := log.Observe("other-ed", "ad", "allow", map[string]any{"digest": "sd", "decision": "deny", "diverged": true, "widening": false}, json.Number("5")); err != nil {
		t.Fatal(err)
	}
	if got := n2zGateCode(PromotionGate(log, opts())); got != "bad_diff" {
		t.Fatalf("another pair: %s", got)
	}

	// a recorded diff whose signature no longer verifies
	log = NewShadowLog(k)
	if _, err := log.Observe("ed", "ad", "allow", diverged, json.Number("5")); err != nil {
		t.Fatal(err)
	}
	if got := n2zGateCode(PromotionGate(log, opts())); got != "ok" {
		t.Fatalf("an intact diff: %s", got)
	}
	log.list["sd"][0]["sig"] = "AAAA"
	if got := n2zGateCode(PromotionGate(log, opts())); got != "bad_diff" {
		t.Fatalf("a tampered diff: %s", got)
	}

	// a counted divergence whose diff is missing
	log = NewShadowLog(k)
	if _, err := log.Observe("ed", "ad", "allow", diverged, json.Number("5")); err != nil {
		t.Fatal(err)
	}
	log.list["sd"] = nil
	if got := n2zGateCode(PromotionGate(log, opts())); got != "bad_diff" {
		t.Fatalf("a missing diff: %s", got)
	}
}

func TestN2zShadowPromotionGateExplanationsMustBeAListOrAbsent(t *testing.T) {
	k := grantsKP("n2z-shadow")
	log := n2zGateLog(t, k, "sd")
	for _, v := range []any{1.0, true, map[string]any{}} {
		o := n2zGateOpts("sd")
		o["explanations"] = v
		res := PromotionGate(log, o)
		if res["ok"] == true || res["code"] != "bad_input" || res["reason"] != "evaluation error (fail closed)" {
			t.Fatalf("%v: %v", v, res)
		}
	}
	for _, v := range []any{nil, "abc", []any{}} {
		o := n2zGateOpts("sd")
		o["explanations"] = v
		if res := PromotionGate(log, o); res["ok"] != true {
			t.Fatalf("%v: %v", v, res)
		}
	}
}

func TestN2zShadowPromotionGateApprovalChecks(t *testing.T) {
	k, other := grantsKP("n2z-shadow"), grantsKP("n2z-shadow-other")
	log := n2zGateLog(t, k, "sd")
	approve := func(signer *KeyPair, sd, ed string) map[string]any {
		a, err := SignPromotionApproval(signer, map[string]any{"shadow_digest": sd, "enforced_digest": ed, "at": json.Number("5")})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	gate := func(surface string, approval any) map[string]any {
		o := n2zGateOpts("sd")
		o["surface"], o["principals"] = surface, []any{k.Public}
		if approval != nil {
			o["approval"] = approval
		}
		return PromotionGate(log, o)
	}
	tampered := approve(k, "sd", "ed")
	tampered["at"] = json.Number("6")
	for label, ap := range map[string]any{
		"no approval":          nil,
		"not an object":        "x",
		"unlisted principal":   approve(other, "sd", "ed"),
		"another shadow":       approve(k, "zz", "ed"),
		"another enforced":     approve(k, "sd", "zz"),
		"a broken signature":   tampered,
		"an approval of a map": map[string]any{},
	} {
		if res := gate("wider", ap); res["ok"] == true || res["code"] != "advisory_wider" {
			t.Fatalf("%s: %v", label, res)
		}
	}
	if res := gate("wider", approve(k, "sd", "ed")); res["ok"] != true || res["surface"] != "wider" {
		t.Fatalf("a valid approval: %v", res)
	}
	if res := gate("unknown", approve(k, "sd", "ed")); res["ok"] != true {
		t.Fatalf("a valid approval for an unknown surface: %v", res)
	}
	if res := gate("unknown", nil); !strings.Contains(res["reason"].(string), "not provably narrower") {
		t.Fatalf("unknown surface reason: %v", res)
	}
	if res := gate("wider", nil); !strings.Contains(res["reason"].(string), "candidate wider on") {
		t.Fatalf("wider surface reason: %v", res)
	}
	for _, s := range []string{"narrower", "equal"} {
		if res := gate(s, nil); res["ok"] != true {
			t.Fatalf("%s needs no approval: %v", s, res)
		}
	}
}

func TestN2zShadowPromoteRefusesUnhashableBundles(t *testing.T) {
	gate := map[string]any{"ok": true}
	cand := map[string]any{"revision": json.Number("2")}
	digest, ok := BundleDigest(cand)
	if !ok {
		t.Fatal("candidate digest")
	}
	bad := map[string]any{"revision": json.Number("1"), "shadow": []any{digest}, "x": killLoneSurrogate}
	out, err := PromoteShadow(bad, cand, gate, json.Number("5"))
	if err == nil || out != nil || err.Error() != "bundleDigest: not canonicalizable" {
		t.Fatalf("an unhashable enforced revision: %v %v", out, err)
	}
	out, err = PromoteShadow(map[string]any{"revision": json.Number("1")}, map[string]any{"x": killLoneSurrogate}, gate, json.Number("5"))
	if err == nil || out != nil || err.Error() != "bundleDigest: not canonicalizable" {
		t.Fatalf("an unhashable candidate: %v %v", out, err)
	}
}
