package pca

import (
	"strings"
	"testing"
)

func l4Misc3Wallet(r *killIntentReq, signed, pcactn map[string]any) map[string]any {
	return IntentWalletCheckIntentRequired(signed, r.Keys, jsNumber(float64(r.Now)), r.Session, r.MapDigest, r.Omega, r.Lifted, pcactn)
}

func TestL4WalletRefusesAQuestionAboutAnotherPCActn(t *testing.T) {
	r := killFixIntentRequired(t)
	if v := r.Check(); v["ok"] != true {
		t.Fatalf("fixture: %v", v)
	}
	g := killFixGrant(t)
	other := killFixPCActn(t, g, killAction{Verb: "pay", Resource: "merchant:m1"}, killActCounter(2))
	v := l4Misc3Wallet(r, r.Signed, other)
	if v["ok"] != false || v["reason"] != "the question is about another action" {
		t.Fatalf("a different pcactn digest is refused: %v", v)
	}
}

func TestL4WalletRefusesAQuestionWithAnotherActionDigest(t *testing.T) {
	r := killFixIntentRequired(t)
	body := map[string]any{}
	for k, v := range r.Body {
		body[k] = v
	}
	body["action_digest"] = killFixDigest("another-action")
	signed, err := SignIntentRequired(body, "site-1", r.Site, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := l4Misc3Wallet(r, signed, r.PCActn)
	if v["ok"] != false || v["reason"] != "the question is about another action" {
		t.Fatalf("a different action digest is refused: %v", v)
	}
}

func TestL4ProfileUsablePassesTheCallerPinToTheSignatureCheck(t *testing.T) {
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := killFixSignedProfile(t, killProfSuite(&SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq}))
	now := jsNumber(float64(killFixNow))
	unpinned := IntentProfileUsable(p.Profile, now, nil, nil, nil, false, nil)
	if unpinned["ok"] != false || strings.HasPrefix(unpinned["reason"].(string), "profile revocation:") {
		t.Fatalf("an unpinned PQ key fails the signature: %v", unpinned)
	}
	pinned := IntentProfileUsable(p.Profile, now, nil, nil, nil, false, map[string]string{p.Owner.Public: pq.Public})
	if pinned["ok"] != false || !strings.HasPrefix(pinned["reason"].(string), "profile revocation:") {
		t.Fatalf("a pinned key passes the signature and reaches the revocation check: %v", pinned)
	}
}

func l4DeltaLearners(t *testing.T) (*IntentLearner, *IntentLearner) {
	t.Helper()
	omega := map[string]any{"verbs": []any{ixLpKillCatVerb("v", []any{map[string]any{"kind": "exact", "value": "A"}})}}
	prev, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := NewIntentLearner(omega, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ixLpKillObserve(t, next, "v", "A", 1)
	return prev, next
}

func TestL4MintDeltaRefusesAWrongPrevWithNothingMinted(t *testing.T) {
	prev, next := l4DeltaLearners(t)
	in := SessionGrantInput{Prev: "not-the-previous-grant"}
	grant, salt, cells, ok, err := IntentMintDelta(prev, next, in, map[string]any{"id": "the-previous-grant"})
	if err == nil || err.Error() != "mintDelta: prev must be the id of the previous session grant" {
		t.Fatalf("got %v", err)
	}
	if grant != nil || salt != "" || cells != 0 || ok {
		t.Fatalf("got %v %q %d %v", grant, salt, cells, ok)
	}
}

func TestL4MintDeltaReturnsTheMintFailureWithNothingMinted(t *testing.T) {
	prev, next := l4DeltaLearners(t)
	in := SessionGrantInput{Session: killFixDigest("session"), Root: killFixDigest("root"), MapDigest: "not-a-digest"}
	grant, salt, cells, ok, err := IntentMintDelta(prev, next, in, nil)
	if err == nil {
		t.Fatal("a bad map digest cannot be minted")
	}
	if grant != nil || salt != "" || cells != 0 || ok {
		t.Fatalf("got %v %q %d %v", grant, salt, cells, ok)
	}
}
