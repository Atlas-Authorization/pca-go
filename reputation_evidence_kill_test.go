package pca

import (
	"math"
	"testing"
)

func repSign(t *testing.T, k *KeyPair, body map[string]any) map[string]any {
	t.Helper()
	c, ok := canonicalLenient(body)
	if !ok {
		t.Fatal("body does not canonicalize")
	}
	rec := map[string]any{}
	for kk, v := range body {
		rec[kk] = v
	}
	rec["sig"] = b64.EncodeToString(k.Sign(append([]byte(settlementDomain), c...)))
	return rec
}

func TestDisputesFromSettlementsRejectsSignedRecordWithoutClaimID(t *testing.T) {
	k := mustKey(t)
	anyone := func(string) (string, bool) { return "agent-1", true }
	good := repSign(t, k, map[string]any{"action": "slash", "claimId": "c1"})
	noClaim := repSign(t, k, map[string]any{"action": "slash"})
	out, err := DisputesFromSettlements([]any{good, noClaim}, k.Public, anyone)
	if err != nil {
		t.Fatal(err)
	}
	ds := out["disputes"].([]any)
	if len(ds) != 1 || ds[0].(map[string]any)["subject"] != "agent-1" || ds[0].(map[string]any)["slashed"] != true {
		t.Fatalf("disputes: %v", ds)
	}
	if out["rejected"].(interface{ String() string }).String() != "1" {
		t.Fatalf("rejected: %v", out["rejected"])
	}
}

func TestDisputesFromSettlementsPropagatesDigestError(t *testing.T) {
	k := mustKey(t)
	// pq_sig is outside the signed body of an ed25519 record, so it verifies, but the record digest cannot canonicalize it
	rec := repSign(t, k, map[string]any{"action": "release", "claimId": "c1"})
	rec["pq_sig"] = math.NaN()
	_, err := DisputesFromSettlements([]any{rec}, k.Public, func(string) (string, bool) { return "a", true })
	if err == nil {
		t.Fatal("an undigestable record did not fail")
	}
}
