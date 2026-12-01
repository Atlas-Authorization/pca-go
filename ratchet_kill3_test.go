package pca

import (
	"crypto/ed25519"
	"math"
	"testing"
)

func TestK4xJsBigIntRefusesASignAfterARadixPrefix(t *testing.T) {
	for _, in := range []string{"0x-5", "0b+1", "0o-7"} {
		if n, err := jsBigInt(in); err == nil || n != nil || err.Error() != "Cannot convert "+in+" to a BigInt" {
			t.Errorf("%q: %v %v", in, n, err)
		}
	}
}

func TestK4xSignAtLeafSurfacesAnUnhashableLeafKey(t *testing.T) {
	st := l2dRatchet(t)
	bad := *st
	bad.LeafPubKeys = append([]string{}, st.LeafPubKeys...)
	bad.LeafPubKeys[0] = killLoneSurrogate
	sig, next, err := SignAtLeaf(&bad, 0, []byte("m"))
	if err == nil || sig != nil || next != nil {
		t.Fatalf("got %v %v %v", sig, next, err)
	}
}

func TestK4xVerifyLeafSignatureRefusesBooleanAndUnreadableIndexes(t *testing.T) {
	st := l2dRatchet(t)
	msg := []byte("m")
	sig, _, err := SignAtLeaf(st, 1, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyLeafSignature(st.RootCommitment, float64(1), msg, sig) {
		t.Fatal("the signature verifies")
	}
	if VerifyLeafSignature(st.RootCommitment, true, msg, sig) {
		t.Error("a boolean leaf index")
	}
	for name, idx := range map[string]any{"bool": true, "string": "1", "nil": nil} {
		cp := map[string]any{}
		for k, v := range sig {
			cp[k] = v
		}
		mp := map[string]any{}
		for k, v := range sig["merklePath"].(map[string]any) {
			mp[k] = v
		}
		mp["index"] = idx
		cp["merklePath"] = mp
		if VerifyLeafSignature(st.RootCommitment, float64(1), msg, cp) {
			t.Errorf("proof index %s accepted", name)
		}
	}
}

func TestK4xLeafIndexToCounterErrorsReturnZero(t *testing.T) {
	for _, in := range []float64{-1, 1.5, math.NaN(), math.Inf(1)} {
		if n, err := LeafIndexToCounter(in); err == nil || n != 0 {
			t.Errorf("%v: %d %v", in, n, err)
		}
	}
	if n, err := LeafIndexToCounter(5); err != nil || n != 5 {
		t.Errorf("got %d %v", n, err)
	}
}

func TestK4xLeafIndexForActionRefusesABooleanCounter(t *testing.T) {
	if n, err := LeafIndexForAction(map[string]any{"counter": true}, 3); err == nil || n != 0 {
		t.Errorf("got %d %v", n, err)
	}
	if n, err := LeafIndexForAction(map[string]any{"counter": float64(2)}, 3); err != nil || n != 2 {
		t.Errorf("got %d %v", n, err)
	}
}

func TestK4xRiskToUnitsAcceptsZeroAndFractions(t *testing.T) {
	for in, want := range map[float64]string{0: "0", 0.5: "500", 0.25: "250"} {
		n, err := RiskToUnits(in)
		if err != nil || n.String() != want {
			t.Errorf("%v: %v %v", in, n, err)
		}
	}
}

func TestK4xRiskQuantizerRoundsATinyRiskUp(t *testing.T) {
	q := &RiskQuantizer{}
	n, err := q.Next(1e-9)
	if err != nil || n.String() != "1" {
		t.Fatalf("got %v %v", n, err)
	}
	n, err = q.Next(0)
	if err != nil || n.String() != "0" {
		t.Fatalf("got %v %v", n, err)
	}
}

func TestK4xVerifyRiskAttestationRefusesANonStringCommitment(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 3)
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := b64.EncodeToString(key.Public().(ed25519.PublicKey))
	att := map[string]any{"actionDigest": "d", "sig": b64.EncodeToString(ed25519.Sign(key, ratchetAttestMessage("d", "")))}
	if !VerifyRiskAttestation("", att, pub) {
		t.Fatal("the empty-commitment attestation verifies for the empty string")
	}
	if VerifyRiskAttestation(nil, att, pub) {
		t.Error("a non-string commitment")
	}
	if VerifyRiskAttestation("", att, nil) {
		t.Error("a non-string authority key")
	}
	if VerifyRiskAttestation("", "x", pub) {
		t.Error("a non-object attestation")
	}
}
