package pca

import (
	"strings"
	"testing"
)

// pvk2Input is a decision input over a fixture grant for a refund the grant's predicates permit.
func pvk2Input(g *killGrant) map[string]any {
	in := pvnInput(g.Grant, map[string]any{"verb": "refund", "resource": "orders/1", "reversibility_class": "reversible"})
	in["now"] = 1500.0
	return in
}

func pvk2Unverified(t *testing.T, in map[string]any) bool {
	t.Helper()
	return pvnHas(pvnReasons(t, DecideNative(in, nil)), "capability chain unverified")
}

// A hybrid-suite root is accepted by the re-verification only under a PQ key the verifier pins for the root issuer; the pins in the
// input must reach the chain verifier.
func TestPolicyVMNativeKill2PqPinsReachChainVerification(t *testing.T) {
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	g := killFixGrant(t, killGrantSuite(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}, ""))
	in := pvk2Input(g)
	delete(in, "chainVerified")

	if !pvk2Unverified(t, in) {
		t.Fatal("a PQ root with no pin must be refused")
	}
	in["pqPins"] = map[string]any{g.Principal.Public: pq.Public}
	if pvk2Unverified(t, in) {
		t.Fatalf("the pinned PQ key must verify the root, got %v", pvnReasons(t, DecideNative(in, nil)))
	}
	in["pqPins"] = map[string]any{g.Principal.Public: "AAAA"}
	if !pvk2Unverified(t, in) {
		t.Fatal("a differing pin must be refused")
	}
}

// A verified narrow block's non-K1 caveats are evaluated as delegated caveats.
func TestPolicyVMNativeKill2NarrowPlainCaveatsAreEvaluated(t *testing.T) {
	g := killFixGrant(t)
	run := func(allow []any) []string {
		n := g12Narrow(g12Hash(t, g.Grant), g.Agent.Public)
		n["caveats"] = []any{map[string]any{"type": "predicates", "allow": allow}}
		body, err := canonBytes(n)
		if err != nil {
			t.Fatal(err)
		}
		n["sig"] = b64.EncodeToString(g.Agent.Sign(append([]byte(NarrowDomain), body...)))
		out := DecideNative(pvk2Input(g), &K1Input{Narrow: n, HasNarrow: true})
		return pvnReasons(t, out)
	}
	if rs := run([]any{}); !pvnHas(rs, "delegated caveat(s) not satisfied: predicates") {
		t.Fatalf("a failing narrow caveat must be reported, got %v", rs)
	}
	rs := run([]any{map[string]any{"verb": "refund", "resource": "*"}})
	for _, r := range rs {
		if strings.Contains(r, "delegated caveat") || strings.Contains(r, "caveat language") {
			t.Fatalf("a satisfied narrow caveat adds no reason, got %v", rs)
		}
	}
}
