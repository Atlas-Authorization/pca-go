package pca

import "testing"

type k8xCaveat struct {
	Type string  `json:"type"`
	At   float64 `json:"at"`
}

func TestRevocationCheckerK8xEnvelopeEvaluatorTakesOnlyObjects(t *testing.T) {
	ctx := map[string]any{"now": 50.0}
	if !EnvelopeCaveatEvaluator(map[string]any{"type": CaveatExpires, "at": 100.0}, ctx) {
		t.Fatal("an unexpired envelope caveat holds")
	}
	if EnvelopeCaveatEvaluator(k8xCaveat{Type: CaveatExpires, At: 100}, ctx) {
		t.Fatal("a caveat that is not an object is refused")
	}
	if EnvelopeCaveatEvaluator("expires", ctx) {
		t.Fatal("a string is not a caveat")
	}
}

func TestRevocationCheckerK8xEpochCallbackOnlyWhenAnEpochWasAccepted(t *testing.T) {
	e := n6zRevNew()
	// an accepted epoch with no callback must not panic
	seed := make([]byte, 32)
	seed[0] = 9
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := SignRevocationEpoch(seed, RevocationEpochBody{InstanceID: "i", GrantRef: "g", Epoch: 5, SetSize: 1, Root: e.root, IssuedAt: 1000, NotAfter: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	p := map[string]any{"grant_ref": "g", "cap_chain": n6zChain("a")}
	o := RevocationCheckerOptions{
		Epoch:          func(RevocationCheckContext) map[string]any { return ep },
		GuardianPublic: kp.Public,
		ProofFor:       e.proofFor,
	}
	n6zWant(t, "no callback", n6zBuild(t, o)(n6zCtx(p)), true, "")
	// a callback with no epoch source is never called
	calls := 0
	o2 := RevocationCheckerOptions{
		Root:            func(RevocationCheckContext) string { return e.root },
		ProofFor:        e.proofFor,
		OnEpochAccepted: func(map[string]any, RevocationCheckContext) { calls++ },
	}
	n6zWant(t, "no epoch source", n6zBuild(t, o2)(n6zCtx(p)), true, "")
	if calls != 0 {
		t.Fatalf("nothing was accepted, yet the callback ran %d times", calls)
	}
}
