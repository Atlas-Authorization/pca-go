package pca

import "testing"

func TestK7xThresholdBadShareDoesNotStopTheList(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	good := thKillShare(t, "agent", a, msg, set, 1)
	unknownRole := map[string]any{"role": "bogus", "publicKey": a.Public}
	unknownAlg := map[string]any{"role": "agent", "publicKey": a.Public, "alg": "no-such-alg", "sig": good["sig"]}
	for name, bad := range map[string]map[string]any{"role not in the set": unknownRole, "unknown alg": unknownAlg} {
		v := VerifyThreshold(map[string]any{"shares": []any{bad, good}}, msg, set, jsNumber(1), nil)
		if !v.OK || v.Count != 1 {
			t.Errorf("%s then a good share: %+v", name, v)
		}
	}
}

func TestK7xThresholdUnknownAlgReason(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	good := thKillShare(t, "agent", a, msg, set, 1)
	bad := map[string]any{"role": "agent", "publicKey": a.Public, "alg": "no-such-alg", "sig": good["sig"]}
	v := VerifyThreshold(map[string]any{"shares": []any{bad}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Count != 0 || v.Reason != "share for role agent declares an unknown signature alg" {
		t.Fatalf("%+v", v)
	}
}

func TestK7xThresholdNamedPqKey(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	const wrong = "share for role agent names a pq_pk that is not the key its role registers"
	// a role that registers no pq_pk: a share naming one (even the empty string) is refused
	plain := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	for name, named := range map[string]any{"empty": "", "text": thKillPq(1), "not text": 5.0} {
		sh := thKillShare(t, "agent", a, msg, plain, 1)
		sh["pq_pk"] = named
		v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, plain, jsNumber(1), nil)
		if v.OK || v.Count != 0 || v.Reason != wrong {
			t.Errorf("unregistered, %s: %+v", name, v)
		}
	}
	// a role that registers a pq_pk: the share must name exactly that key
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": pq.Public}}
	suite := &SuiteOpts{Alg: "ml-dsa-65", Pq: pq}
	sign := func() map[string]any {
		sh, err := SignThresholdShare("agent", a, msg, set, 1, suite)
		if err != nil {
			t.Fatal(err)
		}
		return sh
	}
	sh := sign()
	sh["pq_pk"] = pq.Public
	if v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil); !v.OK || v.Count != 1 {
		t.Fatalf("a share naming the registered pq_pk counts: %+v", v)
	}
	sh = sign()
	sh["pq_pk"] = thKillPq(7)
	if v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil); v.OK || v.Count != 0 || v.Reason != wrong {
		t.Fatalf("another pq_pk: %+v", v)
	}
	sh = sign()
	sh["pq_pk"] = 5.0
	if v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil); v.OK || v.Count != 0 || v.Reason != wrong {
		t.Fatalf("a non-text pq_pk: %+v", v)
	}
}

func TestK7xThresholdVerifierWithOnlyRequiredT(t *testing.T) {
	v, err := CreateThresholdVerifier(ThresholdVerifierOpts{SignerSet: []any{}, RequiredT: func(map[string]any, map[string]any) int { return 2 }})
	if err != nil || v == nil {
		t.Fatalf("%v %v", v, err)
	}
	if v.t != nil {
		t.Fatal("no fixed t was given")
	}
}
