package pca

import "testing"

type frostPqKillWorld struct {
	gpk    string
	art    map[string]any
	msg    []byte
	pq     *PqKeyPair
	signer []int64
}

func frostPqKillMake(t *testing.T) frostPqKillWorld {
	t.Helper()
	kg, err := FrostTrustedDealerKeygen(2, 3, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := GeneratePqKeyPair("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("frost pq kill message")
	art, err := SignHybridFrostCosign(kg.GroupPublicKey, kg.ParticipantShares[:2], msg, HybridFrostCosignOptions{GroupAlg: FrostHybridGroupAlg, GuardianMlDsa: pq})
	if err != nil {
		t.Fatal(err)
	}
	return frostPqKillWorld{gpk: b64.EncodeToString(kg.GroupPublicKey), art: art, msg: msg, pq: pq, signer: []int64{1, 2}}
}

func (w frostPqKillWorld) with(k string, v any) map[string]any {
	c := map[string]any{}
	for kk, vv := range w.art {
		c[kk] = vv
	}
	c[k] = v
	return c
}

func TestFrostPqKillSignRefusesAMismatchedGuardianKey(t *testing.T) {
	kg, err := FrostTrustedDealerKeygen(2, 3, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := GeneratePqKeyPair("ML-DSA-87")
	if err != nil {
		t.Fatal(err)
	}
	res, err := SignHybridFrostCosign(kg.GroupPublicKey, kg.ParticipantShares[:2], []byte("m"), HybridFrostCosignOptions{GroupAlg: FrostHybridGroupAlg, GuardianMlDsa: wrong})
	if err == nil || res != nil {
		t.Fatalf("an ML-DSA-87 guardian key must not co-sign the ML-DSA-65 suite: %v %v", res, err)
	}
}

func TestFrostPqKillVerifyVerdicts(t *testing.T) {
	w := frostPqKillMake(t)
	o := VerifyHybridFrostOptions{GuardianPqPublicKey: w.pq.Public}
	if v := VerifyHybridFrostCosign(w.art, w.msg, w.gpk, w.signer, o); !v.OK || !v.EdOK || !v.PqOK || v.GroupAlg != FrostHybridGroupAlg {
		t.Fatalf("a good hybrid artifact verifies: %+v", v)
	}
	// a registered key of the wrong length is refused for its own reason, not discovered later
	bad := VerifyHybridFrostCosign(w.art, w.msg, w.gpk, w.signer, VerifyHybridFrostOptions{GuardianPqPublicKey: "AAAA"})
	if bad.OK || bad.Reason != "hybrid groupAlg requires a registered guardian ML-DSA-65 public key" {
		t.Fatalf("short registered key: %+v", bad)
	}
	nonStr := VerifyHybridFrostCosign(w.art, w.msg, w.gpk, w.signer, VerifyHybridFrostOptions{GuardianPqPublicKey: 5})
	if nonStr.OK || nonStr.Reason != "hybrid groupAlg requires a registered guardian ML-DSA-65 public key" {
		t.Fatalf("non-string registered key: %+v", nonStr)
	}
	// valid FROST half, wrong ML-DSA half: only the co-signature is blamed
	other := frostPqKillMake(t)
	pqBad := VerifyHybridFrostCosign(w.with("pq_sig", other.art["pq_sig"]), w.msg, w.gpk, w.signer, o)
	if pqBad.OK || !pqBad.EdOK || pqBad.PqOK || pqBad.Reason != "guardian ML-DSA-65 co-signature did not verify" {
		t.Fatalf("bad pq half: %+v", pqBad)
	}
	// wrong FROST half, valid ML-DSA half: the FROST signature is blamed
	edBad := VerifyHybridFrostCosign(w.with("sig", other.art["sig"]), w.msg, w.gpk, w.signer, o)
	if edBad.OK || edBad.EdOK || !edBad.PqOK || edBad.Reason != "FROST Ed25519 group signature did not verify" {
		t.Fatalf("bad ed half: %+v", edBad)
	}
}
