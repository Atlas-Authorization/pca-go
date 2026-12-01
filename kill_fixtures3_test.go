package pca

// More builders of valid signed objects for the survivor-kill tests (see kill_fixtures_test.go), all from the SDK's own producers.
//
//   killFixBeacon(t, g, seq, suite) *killBeacon   a liveness beacon for the grant's scope, issued under killFixKey("beacon-issuer").
//     .Beacon  the JSON-normalized beacon        .Ref  its BeaconRef
//     .Ctx     the `context.beacon` value ServerVerify takes (issuers, beacon, instance); edit pqPins / lastAcceptedSeq on it
//     .Freshness() the killActExtra that makes a PCActn commit to it (freshness.beacon_ref)
//   killFixGrantWithRootCaveats(t, g, extra...) *killGrant   the same grant re-minted with extra capability-level caveats after the
//     envelope (a sealed or K1 caveat, say), so the capability itself carries them.

import "testing"

type killBeacon struct {
	Beacon map[string]any
	Issuer *KeyPair
	Ref    string
	Ctx    map[string]any
}

func killFixBeacon(t *testing.T, g *killGrant, seq int64, suite *SuiteOpts) *killBeacon {
	t.Helper()
	issuer := killFixKey("beacon-issuer")
	scope, _ := g.Grant["id"].(string)
	raw, err := IssueLivenessBeacon(issuer, "inst-1", scope, seq, killFixNow-1_000, 0, suite)
	if err != nil {
		t.Fatalf("killFixBeacon: %v", err)
	}
	b := l7zNorm(t, raw)
	ref, err := BeaconRef(b)
	if err != nil {
		t.Fatalf("killFixBeacon: %v", err)
	}
	ctx := map[string]any{"issuers": []any{issuer.Public}, "beacon": b, "instance": "inst-1"}
	return &killBeacon{Beacon: b, Issuer: issuer, Ref: ref, Ctx: ctx}
}

func (b *killBeacon) Freshness() killActOpt {
	return killActExtra("freshness", map[string]any{"beacon_ref": b.Ref, "epoch": 0, "accumulator_witness": ""})
}

func killFixGrantWithRootCaveats(t *testing.T, g *killGrant, extra ...any) *killGrant {
	t.Helper()
	cs, _ := g.Grant["caveats"].([]any)
	if len(cs) == 0 {
		t.Fatal("killFixGrantWithRootCaveats: the grant has no caveats")
	}
	root, err := MintRoot(g.Principal, g.Agent.Public, append([]any{cs[0]}, extra...), "", nil)
	if err != nil {
		t.Fatalf("killFixGrantWithRootCaveats: %v", err)
	}
	out := *g
	out.Grant = root
	return &out
}

func TestKillFixBeaconVerifies(t *testing.T) {
	g := killFixGrant(t)
	b := killFixBeacon(t, g, 1, nil)
	if v := VerifyLivenessBeaconValue(b.Beacon, map[string]any{"issuers": b.Ctx["issuers"], "now": killFixNow, "instance": "inst-1", "scope": g.Grant["id"]}); !v.OK {
		t.Fatalf("beacon: %+v", v)
	}
	_, p, o := l13Base(t, g, b.Freshness())
	o["context"].(map[string]any)["beacon"] = b.Ctx
	if c := l7zChecks(t, l7zSV(p, o)); c["beacon"] != "pass" {
		t.Errorf("beacon check: %q", c["beacon"])
	}
}

func TestKillFixGrantWithRootCaveatsKeepsEnvelope(t *testing.T) {
	g := killFixGrant(t)
	g2 := killFixGrantWithRootCaveats(t, g, map[string]any{"type": "sealed"})
	cs, _ := g2.Grant["caveats"].([]any)
	if len(cs) != 2 {
		t.Fatalf("caveats: %v", cs)
	}
	if grant, _, _ := l13Base(t, g2); grant["id"] != g2.Grant["id"] {
		t.Errorf("grant id")
	}
}
