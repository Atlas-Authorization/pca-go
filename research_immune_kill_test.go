package pca

import (
	"math"
	"strings"
	"testing"
)

func immuneKillState(stepUps, denies, ewma, n, mean, m2 float64) map[string]any {
	return map[string]any{"baseline": map[string]any{"n": jsNumber(n), "mean": jsNumber(mean), "m2": jsNumber(m2)}, "ewma": jsNumber(ewma),
		"stepUps": jsNumber(stepUps), "denies": jsNumber(denies), "lastAt": jsNumber(0), "seeded": false}
}

func immuneKillBase(kappa, t1, t2 float64) map[string]any {
	w := map[string]any{}
	for _, k := range []string{"alpha", "beta", "gamma", "delta", "epsilon", "zeta"} {
		w[k] = jsNumber(1)
	}
	return map[string]any{"weights": w, "theta1": jsNumber(t1), "theta2": jsNumber(t2), "kappa": jsNumber(kappa), "lambda": jsNumber(1), "rho": jsNumber(1), "bMax": jsNumber(10)}
}

func immuneKillNear(t *testing.T, name string, got any, want float64) {
	t.Helper()
	if g := jsF(got); math.Abs(g-want) > 1e-9 {
		t.Fatalf("%s: %v want %v", name, g, want)
	}
}

func TestImmuneKillDecay(t *testing.T) {
	if immuneDecay(8, 3600000, 3600000) != 4 {
		t.Fatal("one half life halves")
	}
	if immuneDecay(8, 7200000, 3600000) != 2 {
		t.Fatal("two half lives quarter")
	}
	immuneKillNear(t, "half of a half life", immuneDecay(8, 1800000, 3600000), 8*math.Pow(2, -0.5))
	for _, c := range [][3]float64{{5, 0, 1000}, {5, -3, 1000}, {5, -1e9, 1}} {
		if immuneDecay(c[0], c[1], c[2]) != 5 {
			t.Fatalf("%v", c)
		}
	}
	if immuneDecay(0, 100, 1000) != 0 {
		t.Fatal("zero stays zero")
	}
	if !math.IsNaN(immuneDecay(5, 100, math.NaN())) {
		t.Fatal("NaN half life")
	}
	if immuneDecay(5, 1e15, 1000) != 0 {
		t.Fatal("underflow")
	}
	if immuneDecay(1, 3600000*1099, 3600000) != 0 || immuneDecay(1, 3600000*1100, 3600000) != 0 {
		t.Fatal("beyond the underflow point")
	}
}

func TestImmuneKillBaseline(t *testing.T) {
	b := ImmuneEmptyBaseline()
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		r := ImmuneUpdateBaseline(b, bad)
		if jsF(r["n"]) != 1 || jsF(r["mean"]) != 0 || jsF(r["m2"]) != 0 {
			t.Fatalf("%v: %v", bad, r)
		}
	}
	r := ImmuneUpdateBaseline(ImmuneUpdateBaseline(b, 0.5), 1)
	immuneKillNear(t, "n", r["n"], 2)
	immuneKillNear(t, "mean", r["mean"], 0.75)
	immuneKillNear(t, "m2", r["m2"], 0.125)
	if ImmuneBaselineStd(map[string]any{"n": jsNumber(1), "m2": jsNumber(9)}) != 0 {
		t.Fatal("one sample has no deviation")
	}
	immuneKillNear(t, "std", ImmuneBaselineStd(map[string]any{"n": jsNumber(2), "m2": jsNumber(8)}), 2)
}

func TestImmuneKillObserve(t *testing.T) {
	s := ImmuneObserve(InitialImmuneState(), map[string]any{"r": jsNumber(0.5), "at": jsNumber(1000), "stepUp": true})
	immuneKillNear(t, "ewma", s["ewma"], 0.5)
	immuneKillNear(t, "stepUps", s["stepUps"], 1)
	immuneKillNear(t, "denies", s["denies"], 0)
	immuneKillNear(t, "lastAt", s["lastAt"], 1000)
	if s["seeded"] != true {
		t.Fatal("seeded")
	}
	s = ImmuneObserve(s, map[string]any{"r": jsNumber(1), "at": jsNumber(1000 + 3600000), "denied": true})
	immuneKillNear(t, "ewma", s["ewma"], 0.65)
	immuneKillNear(t, "stepUps", s["stepUps"], 0.5)
	immuneKillNear(t, "denies", s["denies"], 1)
	immuneKillNear(t, "n", rsMap(s["baseline"])["n"], 2)
	// an out-of-range or missing risk is clamped, a missing time keeps the last one
	s = ImmuneObserve(s, map[string]any{"r": jsNumber(7)})
	immuneKillNear(t, "ewma", s["ewma"], 0.3*1+0.7*0.65)
	immuneKillNear(t, "lastAt", s["lastAt"], 1000+3600000)
}

func TestImmuneKillValidate(t *testing.T) {
	good := immuneKillState(1, 2, 0.5, 3, 0.5, 1)
	if bad := ValidateImmuneState(good); bad != "" {
		t.Fatal(bad)
	}
	if ValidateImmuneState("x") != "state must be an object" || ValidateImmuneState(nil) != "state must be an object" {
		t.Fatal("non-object")
	}
	if ValidateImmuneState([]any{}) != "baseline missing" {
		t.Fatal("an array has no baseline")
	}
	g := immuneKillState(0, 0, 0, 0, 0, 0)
	g["baseline"] = "x"
	if ValidateImmuneState(g) != "baseline missing" {
		t.Fatal("string baseline")
	}
	delete(g, "baseline")
	if ValidateImmuneState(g) != "baseline missing" {
		t.Fatal("absent baseline")
	}
	g["baseline"] = []any{}
	if ValidateImmuneState(g) != "baseline.n must be an integer in [0, 1e9]" {
		t.Fatalf("array baseline: %q", ValidateImmuneState(g))
	}
}

func TestImmuneKillAssess(t *testing.T) {
	one := ImmuneConfig{Alpha: 0.3, HalfLifeMs: 1, DriftZSat: 1, StepUpSat: 1, DenySat: 1}
	sigs := func(m map[string]any) string {
		var parts []string
		for _, x := range m["signals"].([]any) {
			parts = append(parts, x.(string))
		}
		return strings.Join(parts, "|")
	}
	m := ImmuneAssessWith(immuneKillState(0.33, 0, 0, 0, 0, 0), one)
	if m["level"] != "elevated" || sigs(m) != "" || jsF(m["score"]) != 0.33 {
		t.Fatalf("volatility at the edge: %v", m)
	}
	m = ImmuneAssessWith(immuneKillState(0, 0.33, 0, 0, 0, 0), one)
	if m["level"] != "elevated" || sigs(m) != "" {
		t.Fatalf("violation at the edge: %v", m)
	}
	m = ImmuneAssessWith(immuneKillState(0.32, 0.32, 0, 0, 0, 0), one)
	if m["level"] != "calm" {
		t.Fatalf("below the edge: %v", m)
	}
	m = ImmuneAssessWith(immuneKillState(0.34, 0.35, 0, 0, 0, 0), one)
	if sigs(m) != "elevated step-up rate (0.3)|repeated policy violations (0.3)" || m["level"] != "elevated" {
		t.Fatalf("%v", m)
	}
	m = ImmuneAssessWith(immuneKillState(0.66, 0, 0, 0, 0, 0), one)
	if m["level"] != "high" {
		t.Fatalf("%v", m)
	}
	m = ImmuneAssess(immuneKillState(10, 0, 0, 0, 0, 0))
	if m["level"] != "high" || jsF(m["score"]) != 1 || jsF(rsMap(m["components"])["volatility"]) != 1 || jsF(rsMap(m["components"])["violation"]) != 0 {
		t.Fatalf("%v", m)
	}
	m = ImmuneAssess(immuneKillState(0, 0, 0.3, 5, 0.2, 0.05))
	if sigs(m) != "risk drifted 1.0σ above baseline" || m["level"] != "elevated" {
		t.Fatalf("drift: %v", m)
	}
	m = ImmuneAssess(immuneKillState(0, 0, 0.5, 5, 0.2, 0.05))
	if sigs(m) != "risk drifted 3.0σ above baseline" || m["level"] != "high" {
		t.Fatalf("drift: %v", m)
	}
	if m = ImmuneAssess(immuneKillState(0, 0, 0.5, 4, 0.2, 0.05)); m["level"] != "calm" {
		t.Fatalf("too few samples: %v", m)
	}
	m = ImmuneAssess("x")
	if m["level"] != "high" || jsF(m["score"]) != 1 || sigs(m) != "invalid immune state: state must be an object" {
		t.Fatalf("%v", m)
	}
}

func TestImmuneKillAdapt(t *testing.T) {
	base := immuneKillBase(2, 0.3, 0.6)
	r, err := ImmuneAdapt(base, map[string]any{"score": jsNumber(0.5), "level": "elevated", "signals": []any{"x", "y"}})
	if err != nil || r["changed"] != true {
		t.Fatalf("%v %v", r, err)
	}
	p := r["policy"].(map[string]any)
	immuneKillNear(t, "kappa", p["kappa"], 4)
	immuneKillNear(t, "theta1", p["theta1"], 0.21)
	immuneKillNear(t, "theta2", p["theta2"], 0.42)
	if r["rationale"] != "elevated: x; y → κ ×2.00, θ ×0.70" {
		t.Fatalf("%v", r["rationale"])
	}
	if jsF(base["kappa"]) != 2 {
		t.Fatal("the base must not be modified")
	}
	pw := p["weights"].(map[string]any)
	pw["alpha"] = jsNumber(99)
	if jsF(base["weights"].(map[string]any)["alpha"]) != 1 {
		t.Fatal("weights must be copied")
	}
	r, _ = ImmuneAdapt(base, map[string]any{"score": jsNumber(0.5), "level": "elevated", "signals": []any{}})
	if r["rationale"] != "elevated: threat score 0.50 → κ ×2.00, θ ×0.70" {
		t.Fatalf("%v", r["rationale"])
	}
	r, _ = ImmuneAdapt(base, map[string]any{"score": jsNumber(0.333), "level": "elevated"})
	if !strings.HasPrefix(r["rationale"].(string), "elevated: threat score 0.33 → ") {
		t.Fatalf("%v", r["rationale"])
	}
	r, _ = ImmuneAdapt(base, map[string]any{"score": math.NaN(), "level": "high"})
	immuneKillNear(t, "worst case kappa", r["policy"].(map[string]any)["kappa"], 6)
	r, err = ImmuneAdapt(base, map[string]any{"score": jsNumber(0), "level": "calm"})
	if err != nil || r["changed"] != false || r["rationale"] != "calm — baseline policy" {
		t.Fatalf("%v %v", r, err)
	}
	if _, err = ImmuneAdapt(nil, map[string]any{"score": jsNumber(0.5)}); err == nil || err.Error() != "base policy missing" {
		t.Fatalf("%v", err)
	}
	// a base without weights cannot be adapted: it is kept, not an error
	bad := immuneKillBase(2, 0.3, 0.6)
	delete(bad, "weights")
	r, err = ImmuneAdapt(bad, map[string]any{"score": jsNumber(0.5), "level": "elevated"})
	if err != nil || r["changed"] != false || !strings.HasPrefix(r["rationale"].(string), "adaptation rejected (risk_policy.weights.alpha must be finite and >= 0) — kept baseline") {
		t.Fatalf("%v %v", r, err)
	}
}

func TestImmuneKillNoWiden(t *testing.T) {
	base := immuneKillBase(2, 0.3, 0.6)
	with := func(k string, v any) map[string]any {
		a := immuneKillBase(2, 0.3, 0.6)
		a[k] = v
		return a
	}
	cases := []struct {
		a    map[string]any
		want string
	}{
		{immuneKillBase(3, 0.2, 0.5), ""},
		{immuneKillBase(2, 0.3, 0.6), ""},
		{with("kappa", "x"), "kappa and theta must be numbers"},
		{with("theta1", nil), "kappa and theta must be numbers"},
		{with("theta2", true), "kappa and theta must be numbers"},
		{with("kappa", jsNumber(1.5)), "kappa decreased"},
		{with("theta1", jsNumber(0.4)), "theta1 increased"},
		{with("theta2", jsNumber(0.7)), "theta2 increased"},
		{with("lambda", jsNumber(2)), "lambda changed"},
		{with("rho", jsNumber(2)), "rho changed"},
		{with("bMax", jsNumber(2)), "bMax changed"},
	}
	for _, c := range cases {
		got, err := ImmuneNoWidenViolation(base, c.a)
		if err != nil || got != c.want {
			t.Fatalf("%v: %q %v want %q", c.a, got, err, c.want)
		}
	}
	a := immuneKillBase(2, 0.3, 0.6)
	a["weights"].(map[string]any)["beta"] = jsNumber(5)
	if got, _ := ImmuneNoWidenViolation(base, a); got != "weights.beta changed" {
		t.Fatalf("%q", got)
	}
	a = immuneKillBase(2, 0.3, 0.6)
	delete(a, "weights")
	if _, err := ImmuneNoWidenViolation(base, a); err == nil || err.Error() != "adapted.weights missing" {
		t.Fatalf("%v", err)
	}
	if _, err := ImmuneNoWidenViolation(a, base); err == nil || err.Error() != "base.weights missing" {
		t.Fatalf("%v", err)
	}
	if err := ImmuneAssertNoWiden(base, with("kappa", jsNumber(1))); err == nil || err.Error() != "immune: adaptation widens the policy (kappa decreased)" {
		t.Fatalf("%v", err)
	}
	if err := ImmuneAssertNoWiden(base, base); err != nil {
		t.Fatal(err)
	}
}

func TestImmuneKillTightening(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	key, _ := KeyPairFromSeed(seed)
	base := immuneKillBase(2, 0.3, 0.6)
	state := immuneKillState(10, 0, 0, 0, 0, 0)
	p, err := IssueTighteningProposal(base, state, jsNumber(1), jsNumber(1000), seed)
	if err != nil {
		t.Fatal(err)
	}
	if !immuneSame(p["v"], jsNumber(1)) || p["guardian"] != key.Public || jsF(p["epoch"]) != 1 || jsF(p["issued_at"]) != 1000 {
		t.Fatalf("%v", p)
	}
	if p["policy"].(map[string]any)["kappa"] == nil || len(p["sig"].(string)) != 86 {
		t.Fatalf("%v", p)
	}
	opts := func() map[string]any {
		return map[string]any{"guardian": key.Public, "lastEpoch": jsNumber(0), "now": jsNumber(2000), "maxAgeMs": jsNumber(5000)}
	}
	r := ApplyTightening(base, p, opts())
	if r["ok"] != true || jsF(r["epoch"]) != 1 {
		t.Fatalf("%v", r)
	}
	immuneKillNear(t, "kappa", r["policy"].(map[string]any)["kappa"], 6)
	refuse := func(name string, b, prop, o map[string]any, want string) {
		t.Helper()
		got := ApplyTightening(b, prop, o)
		if got["ok"] != false || got["reason"] != want {
			t.Fatalf("%s: %v want %q", name, got, want)
		}
	}
	clone := func() map[string]any {
		c := map[string]any{}
		for k, v := range p {
			c[k] = v
		}
		return c
	}
	refuse("nil proposal", base, nil, opts(), "malformed")
	c := clone()
	c["v"] = jsNumber(2)
	refuse("version", base, c, opts(), "malformed")
	c = clone()
	delete(c, "v")
	refuse("no version", base, c, opts(), "malformed")
	c = clone()
	delete(c, "sig")
	refuse("no sig", base, c, opts(), "malformed")
	c = clone()
	c["sig"] = 5.0
	refuse("sig type", base, c, opts(), "malformed")
	c = clone()
	delete(c, "guardian")
	refuse("no guardian", base, c, opts(), "malformed")
	c = clone()
	c["guardian"] = 5.0
	refuse("guardian type", base, c, opts(), "malformed")
	o := opts()
	delete(o, "guardian")
	refuse("no pin", base, p, o, "guardian")
	o["guardian"] = 5.0
	refuse("pin type", base, p, o, "guardian")
	o["guardian"] = B64u(make([]byte, 32))
	refuse("other pin", base, p, o, "guardian")
	c = clone()
	c["epoch"] = jsNumber(2)
	refuse("tampered", base, c, opts(), "signature")
	refuse("invalid base", map[string]any{}, p, opts(), "invalid-policy")
	refuse("other base", immuneKillBase(2.5, 0.3, 0.6), p, opts(), "base")
	o = opts()
	o["now"] = jsNumber(999)
	refuse("from the future", base, p, o, "stale")
	o["now"] = jsNumber(6001)
	refuse("too old", base, p, o, "stale")
	o["now"] = jsNumber(6000)
	if ApplyTightening(base, p, o)["ok"] != true {
		t.Fatal("exactly maxAge old is still fresh")
	}
	o["now"] = jsNumber(1000)
	if ApplyTightening(base, p, o)["ok"] != true {
		t.Fatal("issued now")
	}
	o = opts()
	delete(o, "maxAgeMs")
	refuse("no max age", base, p, o, "stale")
	o = opts()
	delete(o, "now")
	refuse("no now", base, p, o, "stale")
	o = opts()
	o["now"] = math.Inf(1)
	refuse("infinite now", base, p, o, "stale")
	o = opts()
	o["lastEpoch"] = jsNumber(1)
	refuse("replay", base, p, o, "replayed-epoch")
	o["lastEpoch"] = jsNumber(0.5)
	if ApplyTightening(base, p, o)["ok"] != true {
		t.Fatal("a floor below the epoch")
	}
	o = opts()
	o["state"] = immuneKillState(0, 0, 0, 0, 0, 0)
	refuse("state mismatch", base, p, o, "state-mismatch")
	o["state"] = state
	if ApplyTightening(base, p, o)["ok"] != true {
		t.Fatal("a matching state")
	}
	// a correctly signed proposal that loosens the base
	loose := immuneKillBase(1, 0.3, 0.6)
	bd, _ := ImmunePolicyDigest(base)
	claim := map[string]any{"v": jsNumber(1), "base_digest": bd, "state_digest": "x", "epoch": jsNumber(1), "issued_at": jsNumber(1000),
		"policy": loose, "rationale": "r", "guardian": key.Public}
	msg, err := immuneTighteningMessage(claim)
	if err != nil {
		t.Fatal(err)
	}
	claim["sig"] = B64u(key.Sign(msg))
	refuse("widens", base, claim, opts(), "widens")
	// and one without a policy object
	delete(claim, "sig")
	claim["policy"] = "x"
	msg, _ = immuneTighteningMessage(claim)
	claim["sig"] = B64u(key.Sign(msg))
	refuse("no policy", base, claim, opts(), "invalid-policy")
}

func TestImmuneKillIssueErrors(t *testing.T) {
	seed := make([]byte, 32)
	base, state := immuneKillBase(2, 0.3, 0.6), immuneKillState(10, 0, 0, 0, 0, 0)
	cases := []struct {
		name         string
		base         map[string]any
		epoch, now   any
		seed         []byte
		want         string
		wantContains bool
	}{
		{"bad base", map[string]any{}, jsNumber(1), jsNumber(1), seed, "issueTighteningProposal: risk_policy.weights missing", false},
		{"epoch 0", base, jsNumber(0), jsNumber(1), seed, "issueTighteningProposal: epoch must be an integer >= 1", false},
		{"epoch frac", base, jsNumber(1.5), jsNumber(1), seed, "issueTighteningProposal: epoch must be an integer >= 1", false},
		{"epoch str", base, "1", jsNumber(1), seed, "issueTighteningProposal: epoch must be an integer >= 1", false},
		{"now NaN", base, jsNumber(1), math.NaN(), seed, "issueTighteningProposal: now must be finite", false},
		{"now str", base, jsNumber(1), "1", seed, "issueTighteningProposal: now must be finite", false},
		{"now inf", base, jsNumber(1), math.Inf(1), seed, "issueTighteningProposal: now must be finite", false},
		{"seed", base, jsNumber(1), jsNumber(1), []byte{1}, "seed", true},
	}
	for _, c := range cases {
		_, err := IssueTighteningProposal(c.base, state, c.epoch, c.now, c.seed)
		if err == nil || (!c.wantContains && err.Error() != c.want) || (c.wantContains && !strings.Contains(err.Error(), c.want)) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if _, err := IssueTighteningProposal(base, state, jsNumber(1), jsNumber(0), seed); err != nil {
		t.Fatalf("now 0 is finite: %v", err)
	}
}
