package pca

import (
	"math"
	"testing"
)

func TestImmuneKill2DriftNeedsASpreadAboveTheFloor(t *testing.T) {
	// the baseline deviation is exactly 1e-9: at the floor there is no drift signal, so a huge excess is not a threat
	s := map[string]any{"baseline": map[string]any{"n": 5.0, "mean": 0.0, "m2": 5e-18}, "ewma": 0.5, "stepUps": 0.0, "denies": 0.0, "lastAt": 0.0, "seeded": false}
	if std := ImmuneBaselineStd(s["baseline"].(map[string]any)); std != 1e-9 {
		t.Fatalf("fixture deviation %v", std)
	}
	m := ImmuneAssess(s)
	if m["level"] != "calm" || jsF(m["score"]) != 0 || len(m["signals"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
}

func TestImmuneKill2DriftSignalIsStrictlyAbove033(t *testing.T) {
	one := ImmuneConfig{Alpha: 0.3, HalfLifeMs: 1, DriftZSat: 1, StepUpSat: 1, DenySat: 1}
	// deviation exactly 1, ewma 0.33 above the mean: drift is exactly 0.33, which raises the level but names no signal
	m := ImmuneAssessWith(immuneKillState(0, 0, 0.33, 5, 0, 5), one)
	if m["level"] != "elevated" || len(m["signals"].([]any)) != 0 || jsF(m["score"]) != 0.33 {
		t.Fatalf("%v", m)
	}
	m = ImmuneAssessWith(immuneKillState(0, 0, 0.34, 5, 0, 5), one)
	if sigs := m["signals"].([]any); len(sigs) != 1 || sigs[0] != "risk drifted 0.3σ above baseline" {
		t.Fatalf("%v", m)
	}
}

func TestImmuneKill2AdaptationThatLoosensTheBaseIsKept(t *testing.T) {
	base := immuneKillBase(2, 0.3, 0.6)
	r, err := ImmuneAdaptWith(base, map[string]any{"score": jsNumber(0.5), "level": "elevated", "signals": []any{}}, AdaptConfig{MaxKappaMult: 0.5, MinThetaMult: 0.5})
	if err != nil || r["changed"] != false || r["rationale"] != "adaptation rejected (kappa decreased) — kept baseline" {
		t.Fatalf("%v %v", r, err)
	}
	if got, ok := r["policy"].(map[string]any); !ok || jsF(got["kappa"]) != 2 {
		t.Fatalf("the base policy is returned: %v", r["policy"])
	}
}

func n4vTightening(t *testing.T) (key *KeyPair, base, p map[string]any, opts func() map[string]any) {
	t.Helper()
	seed := make([]byte, 32)
	seed[0] = 9
	key, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	base = immuneKillBase(2, 0.3, 0.6)
	p, err = IssueTighteningProposal(base, immuneKillState(10, 0, 0, 0, 0, 0), jsNumber(1), jsNumber(1000), seed)
	if err != nil {
		t.Fatal(err)
	}
	opts = func() map[string]any {
		return map[string]any{"guardian": key.Public, "lastEpoch": jsNumber(0), "now": jsNumber(2000), "maxAgeMs": jsNumber(5000)}
	}
	return key, base, p, opts
}

func n4vResign(t *testing.T, key *KeyPair, p map[string]any, field string, v any) map[string]any {
	t.Helper()
	c := map[string]any{}
	for k, x := range p {
		if k != "sig" {
			c[k] = x
		}
	}
	c[field] = v
	msg, err := immuneTighteningMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	c["sig"] = B64u(key.Sign(msg))
	return c
}

func TestImmuneKill2TighteningRefusals(t *testing.T) {
	key, base, p, opts := n4vTightening(t)
	if r := ApplyTightening(base, p, opts()); r["ok"] != true {
		t.Fatalf("the honest proposal is accepted: %v", r)
	}
	refuse := func(name string, prop, o map[string]any, want string) {
		t.Helper()
		if got := ApplyTightening(base, prop, o); got["ok"] != false || got["reason"] != want {
			t.Fatalf("%s: %v want %q", name, got, want)
		}
	}
	// a claim that cannot be canonicalised is malformed, not a bad signature
	c := map[string]any{}
	for k, x := range p {
		c[k] = x
	}
	c["epoch"] = math.NaN()
	if _, err := immuneTighteningMessage(map[string]any{"epoch": math.NaN()}); err == nil {
		t.Fatal("a NaN cannot be canonicalised")
	}
	refuse("uncanonical claim", c, opts(), "malformed")
	// an infinite clock is stale even when the age window is unbounded
	o := opts()
	o["now"] = math.Inf(1)
	o["maxAgeMs"] = math.Inf(1)
	refuse("infinite now, unbounded age", p, o, "stale")
	// a time that is not a number is stale
	refuse("issued_at not a number", n4vResign(t, key, p, "issued_at", "soon"), opts(), "stale")
	// epochs must be integers, not just above the floor
	refuse("fractional epoch", n4vResign(t, key, p, "epoch", jsNumber(1.5)), opts(), "replayed-epoch")
	refuse("string epoch", n4vResign(t, key, p, "epoch", "2"), opts(), "replayed-epoch")
}
