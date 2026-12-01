package pca

import (
	"errors"
	"testing"
)

func bsk2Ledger(t *testing.T) *StoreBondLedger {
	t.Helper()
	store, err := NewKvBondStore(NewMemoryAtomicKV())
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewStoreBondLedger(StoreBondLedgerOptions{BondPlannerOptions: BondPlannerOptions{Guardian: killFixKey("guardian")}, Store: store,
		Clock: func() float64 { return float64(killFixNow) }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Deposit("dep", 1000); err != nil {
		t.Fatal(err)
	}
	return l
}

func bsk2Claim(t *testing.T, ref string, windowMs float64) (map[string]any, map[string]any, *killGrant) {
	t.Helper()
	g := killFixGrant(t)
	pc := killFixPCActn(t, g, killAction{})
	now := float64(killFixNow)
	claim, err := OpenOptimistic(pc, OpenOptimisticOptions{BondRef: ref, ClaimedR: 0.1, ChallengeWindowMs: &windowMs, IssuedAt: &now, ServerNow: &now}, g.Agent)
	if err != nil {
		t.Fatal(err)
	}
	return claim, pc, g
}

// The 30 s floor is inclusive: a window of exactly 30000 ms opens, one millisecond less is refused with the floor in the message.
func TestBondStoreKill2OpenClaimWindowFloor(t *testing.T) {
	l := bsk2Ledger(t)
	claim, pc, g := bsk2Claim(t, "b-floor", 30000)
	if _, err := l.OpenClaim(claim, pc, g.Agent.Public, 10, "dep", nil); err != nil {
		t.Fatalf("a window equal to the floor opens: %v", err)
	}
	claim, pc, g = bsk2Claim(t, "b-below", 29999)
	_, err := l.OpenClaim(claim, pc, g.Agent.Public, 10, "dep", nil)
	bskCode(t, err, "invalid_claim")
	if want := "invalid_claim: challenge window 29999 ms is below the 30000 ms floor"; err.Error() != want {
		t.Fatalf("message %q, want %q", err.Error(), want)
	}
}

// Revocation slashing of a registered bond needs the claim: the digest failure is reported as it is, not as a claim mismatch.
func TestBondStoreKill2RevocationGateReportsMissingClaim(t *testing.T) {
	l := bsk2Ledger(t)
	claim, pc, g := bsk2Claim(t, "b-rev", 60000)
	if _, err := l.OpenClaim(claim, pc, g.Agent.Public, 10, "dep", nil); err != nil {
		t.Fatal(err)
	}
	_, err := l.SlashBondOnRevocation(SlashParams{ClaimID: "b-rev", Treasury: "t", CompensationAccount: "c", RevokedCapID: "x"})
	if err == nil {
		t.Fatal("a registered bond is not slashed without its claim")
	}
	var be *BondStoreError
	if errors.As(err, &be) || err.Error() != "a claim is required" {
		t.Fatalf("want the bare digest error, got %v", err)
	}
}
