package pca

import (
	"crypto/ed25519"
	"math"
	"strings"
	"testing"
)

// The largest safe integer is a well-formed counter: it is refused for exceeding the capacity, not for being malformed.
func TestP8xCounterToLeafIndexLargestSafeCounter(t *testing.T) {
	n, err := CounterToLeafIndex(float64(jsMaxSafe), 3)
	ce, ok := err.(*CodedError)
	if err == nil || n != 0 || !ok || ce.Code != "leaf_out_of_range" || !strings.Contains(ce.Msg, "exceeds the ratchet capacity") {
		t.Fatalf("got %d %v", n, err)
	}
}

func TestP8xRiskQuantizerRefusesEveryBadRisk(t *testing.T) {
	for name, r := range map[string]float64{"nan": math.NaN(), "+inf": math.Inf(1), "-inf": math.Inf(-1), "negative": -1} {
		q := &RiskQuantizer{}
		n, err := q.Next(r)
		if err == nil || n != nil || err.Error() != "risk must be a finite number >= 0" {
			t.Errorf("%s: %v %v", name, n, err)
		}
	}
}

func TestP8xBudgetCeilingUnitsRefusesANonFiniteBound(t *testing.T) {
	const msg = "safety bound (bMax/kappa) must be finite and >= 0"
	for name, p := range map[string]map[string]any{
		"non-numeric bMax": {"bMax": "x", "kappa": 1.0},
		"infinite bMax":    {"bMax": math.Inf(1), "kappa": 1.0},
	} {
		if n, err := BudgetCeilingUnits(p); err == nil || n != nil || err.Error() != msg {
			t.Errorf("%s: %v %v", name, n, err)
		}
	}
}

// Without a store nothing can be recorded, so a valid signature is still refused.
func TestP8xVerifyLeafSignatureOnceNeedsAStore(t *testing.T) {
	st := l2dRatchet(t)
	msg := []byte("m")
	sig, _, err := SignAtLeaf(st, 0, msg)
	if err != nil {
		t.Fatal(err)
	}
	if v := VerifyLeafSignatureOnce(st.RootCommitment, float64(0), msg, sig, &MemorySpentLeafStore{}); !v.OK {
		t.Fatalf("precondition: the signature is accepted with a store: %+v", v)
	}
	if v := VerifyLeafSignatureOnce(st.RootCommitment, float64(0), msg, sig, nil); v.OK || v.Reason != "store-error" {
		t.Fatalf("got %+v", v)
	}
}

// An attestation over an empty commitment does not vouch for a commitment that is not a string.
func TestP8xVerifyRiskAttestationNeedsStringCommitment(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	pub := b64.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), ratchetAttestMessage("d", ""))
	att := map[string]any{"actionDigest": "d", "sig": b64.EncodeToString(sig)}
	if !VerifyRiskAttestation("", att, pub) {
		t.Fatal("precondition: the attestation over the empty commitment verifies")
	}
	if VerifyRiskAttestation(5.0, att, pub) {
		t.Fatal("a non-string commitment must be refused")
	}
}
