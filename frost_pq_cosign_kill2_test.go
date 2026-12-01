package pca

import (
	"fmt"
	"testing"
)

func TestP8xResolveFrostGroupAlgUnknownIsEmpty(t *testing.T) {
	alg, ok := ResolveFrostGroupAlg("bogus", true)
	if alg != "" || ok {
		t.Fatalf("got %q %v", alg, ok)
	}
	alg, ok = ResolveFrostGroupAlg(nil, false)
	if alg != DefaultFrostGroupAlg || !ok {
		t.Fatalf("absent: %q %v", alg, ok)
	}
}

func TestP8xSignHybridFrostCosignRefusals(t *testing.T) {
	kg, err := FrostTrustedDealerKeygen(2, 3, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("p8x refusals")
	res, err := SignHybridFrostCosign(kg.GroupPublicKey, kg.ParticipantShares[:2], msg, HybridFrostCosignOptions{GroupAlg: "bogus"})
	if err == nil || res != nil || err.Error() != "signHybridFrostCosign: unknown groupAlg 'bogus'" {
		t.Fatalf("unknown alg: %v %v", res, err)
	}
	res, err = SignHybridFrostCosign(kg.GroupPublicKey, kg.ParticipantShares[:2], msg, HybridFrostCosignOptions{GroupAlg: FrostHybridGroupAlg})
	want := fmt.Sprintf("signHybridFrostCosign: '%s' requires a guardian ML-DSA-65 key pair", FrostHybridGroupAlg)
	if err == nil || res != nil || err.Error() != want {
		t.Fatalf("no guardian key: %v %v", res, err)
	}
}
