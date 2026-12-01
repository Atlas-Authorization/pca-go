package pca

import (
	"math"
	"strings"
	"testing"
)

func TestP8xNamedUnmetLimitReasonNeedsAList(t *testing.T) {
	if got := NamedUnmetLimitReason("not a list", map[string]any{}); got != "" {
		t.Fatalf("got %q", got)
	}
}

// A workflow carrying a member besides body and sig is malformed even when everything else is sound.
func TestP8xWorkflowCommitmentRefusesAnExtraMember(t *testing.T) {
	pr := newKey(t)
	sw := g09wSign(t, pr, g09wBody(pr.id, []any{g09wStep("a")}, []any{}))
	if got := WorkflowCommitmentError(sw, pr.id, jnum(1500)); got != "" {
		t.Fatalf("precondition: the sound workflow is accepted: %q", got)
	}
	padded := map[string]any{"extra": jnum(1)}
	for k, v := range sw {
		padded[k] = v
	}
	if got := WorkflowCommitmentError(padded, pr.id, jnum(1500)); got != "bad_workflow" {
		t.Fatalf("got %q", got)
	}
}

// A sound receipt chain is no offence: no index, not bad, no error.
func TestP8xWorkflowReceiptErrorSoundChain(t *testing.T) {
	pr := newKey(t)
	body := g09wBody(pr.id, []any{g09wStep("a")}, []any{})
	at, bad, err := WorkflowReceiptError(body, "s", nil, 1500)
	if at != 0 || bad || err != nil {
		t.Fatalf("got %d %v %v", at, bad, err)
	}
}

func TestP8xVerifyChainCheapRefusalsCountNoPqHops(t *testing.T) {
	over := map[string]any{"caveats": make([]any, MaxCaveatsPerHop+1)}
	if n, r := VerifyChainCheap([]any{over}, "", false, nil); n != 0 || r != CaveatLimitReason {
		t.Fatalf("caveat limit: %d %q", n, r)
	}
	k1, k2, k3, k4 := newKey(t), newKey(t), newKey(t), newKey(t)
	root := mkCap(t, k1, k2.id, []any{}, "", nil)
	if n, r := VerifyChainCheap([]any{root}, "", false, nil); n != 0 || r != "" {
		t.Fatalf("precondition: the root alone is sound: %d %q", n, r)
	}
	if n, r := VerifyChainCheap([]any{root}, "", false, []string{"ml-dsa-65"}); n != 0 || r != "hop 0: signature suite 'ed25519' is not allowed by this verifier's suite policy" {
		t.Fatalf("suite policy: %d %q", n, r)
	}
	if n, r := VerifyChainCheap([]any{root}, k3.id, true, nil); n != 0 || r != "hop 0: root issuer is not the expected principal" {
		t.Fatalf("root issuer: %d %q", n, r)
	}
	badParent := mkCap(t, k2, k3.id, []any{}, "bogus", nil)
	if n, r := VerifyChainCheap([]any{root, badParent}, "", false, nil); n != 0 || r != "hop 1: broken parent link" {
		t.Fatalf("parent link: %d %q", n, r)
	}
	ph, err := CapHash(root)
	if err != nil {
		t.Fatal(err)
	}
	wrongIssuer := mkCap(t, k3, k4.id, []any{}, ph, nil)
	if n, r := VerifyChainCheap([]any{root, wrongIssuer}, "", false, nil); n != 0 || r != "hop 1: issuer is not the parent's bound holder" {
		t.Fatalf("issuer: %d %q", n, r)
	}
	uncanon := map[string]any{"id": "a", "issuer": "i", "holder": "h", "body_digest": "b", "sig": "s",
		"caveats": []any{map[string]any{"type": "t", "v": math.NaN()}}}
	if n, r := VerifyChainCheap([]any{uncanon}, "", false, nil); n != 0 || r != "hop 0: malformed body" {
		t.Fatalf("uncanonical body: %d %q", n, r)
	}
}

func TestP8xHolderPqKey(t *testing.T) {
	if pk, ok := HolderPqKey("ed25519", "pk", "pk"); pk != "" || ok {
		t.Fatalf("a suite without a PQ key has none: %q %v", pk, ok)
	}
	if pk, ok := HolderPqKey("ml-dsa-65", "pk", "not-the-commitment"); pk != "" || ok {
		t.Fatalf("an unbound key: %q %v", pk, ok)
	}
	if pk, ok := HolderPqKey("ml-dsa-65", "pk", holderPqCommitment("pk")); pk != "pk" || !ok {
		t.Fatalf("a bound key: %q %v", pk, ok)
	}
}

func TestP8xFetchDiscoveryNeedsAFetch(t *testing.T) {
	got, err := FetchDiscovery("https://rs.example", nil)
	if err == nil || got != nil || !strings.HasPrefix(err.Error(), "fetchDiscovery: no fetch available") {
		t.Fatalf("got %v %v", got, err)
	}
}
