package pca

import (
	"math"
	"testing"
)

func p6xPqSuite(t *testing.T) (*PqKeyPair, *SuiteOpts) {
	t.Helper()
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return pq, &SuiteOpts{Alg: "ml-dsa-65", Pq: pq}
}

func p6xBareSig(t *testing.T, k *KeyPair, msg []byte) any {
	t.Helper()
	sh, err := SignPreparedShare("agent", k, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sh["sig"]
}

func TestP6xThresholdBadPqShareDoesNotStopTheList(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	pq, suite := p6xPqSuite(t)
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": pq.Public}}
	bad, err := SignThresholdShare("agent", a, msg, set, 1, suite)
	if err != nil {
		t.Fatal(err)
	}
	bad["pq_pk"] = thKillPq(7)
	good, err := SignThresholdShare("agent", a, msg, set, 1, suite)
	if err != nil {
		t.Fatal(err)
	}
	v := VerifyThreshold(map[string]any{"shares": []any{bad, good}}, msg, set, jsNumber(1), nil)
	if !v.OK || v.Count != 1 {
		t.Fatalf("%+v", v)
	}
}

func TestP6xThresholdPqShareNeedsARegisteredPq(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	_, suite := p6xPqSuite(t)
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	sh, err := SignThresholdShare("agent", a, msg, set, 1, suite)
	if err != nil {
		t.Fatal(err)
	}
	v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Count != 0 || v.Reason != "invalid signature for role agent" {
		t.Fatalf("a PQ share for a role with no registered pq_pk: %+v", v)
	}
}

func TestP6xThresholdKeyMismatchDoesNotStopTheList(t *testing.T) {
	a, g, other := thSeedKey(t, 1), thSeedKey(t, 2), thSeedKey(t, 9)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": g.Public}}
	forged := thKillShare(t, "guardian", other, msg, set, 1)
	good := thKillShare(t, "agent", a, msg, set, 1)
	v := VerifyThreshold(map[string]any{"shares": []any{forged, good}}, msg, set, jsNumber(1), nil)
	if !v.OK || v.Count != 1 {
		t.Fatalf("%+v", v)
	}
}

func TestP6xThresholdUnhashableSignerSetFailsClosed(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public, "x": math.NaN()}}
	sh := map[string]any{"role": "agent", "publicKey": a.Public, "sig": "AAAA"}
	v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Count != 0 || v.Reason != "invalid signature for role agent" {
		t.Fatalf("%+v", v)
	}
	one := 1
	if _, err := CreateThresholdVerifier(ThresholdVerifierOpts{SignerSet: set, T: &one}); err == nil {
		t.Fatal("a signer set that cannot be normalised is refused at construction")
	}
}

func TestP6xThresholdBaselineHolderMustBeTheAgentKey(t *testing.T) {
	a, g := thSeedKey(t, 1), thSeedKey(t, 2)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": g.Public}}
	// a valid agent signature, but the leaf holder is another key
	base := &AgentLeafBaseline{Holder: g.Public, Sig: p6xBareSig(t, a, msg)}
	if v := VerifyThreshold(nil, msg, set, jsNumber(1), base); v.OK || v.Count != 0 {
		t.Fatalf("holder is not the agent key: %+v", v)
	}
	// an invalid signature under the agent's own key
	base = &AgentLeafBaseline{Holder: a.Public, Sig: p6xBareSig(t, g, msg)}
	if v := VerifyThreshold(nil, msg, set, jsNumber(1), base); v.OK || v.Count != 0 {
		t.Fatalf("invalid leaf signature: %+v", v)
	}
	// a holder that is not text never counts
	base = &AgentLeafBaseline{Holder: 5.0, Sig: p6xBareSig(t, a, msg)}
	if v := VerifyThreshold(nil, msg, set, jsNumber(1), base); v.OK || v.Count != 0 {
		t.Fatalf("non-text holder: %+v", v)
	}
}

func TestP6xThresholdBaselineDoesNotDoubleCountTheAgent(t *testing.T) {
	a, g := thSeedKey(t, 1), thSeedKey(t, 2)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": g.Public}}
	explicit := thKillShare(t, "agent", a, msg, set, 2)
	base := &AgentLeafBaseline{Holder: a.Public, Sig: p6xBareSig(t, a, msg)}
	v := VerifyThreshold(map[string]any{"shares": []any{explicit}}, msg, set, jsNumber(2), base)
	if v.OK || v.Count != 1 || v.Reason != "only 1 distinct valid key(s), need 2" {
		t.Fatalf("the agent already counted by its explicit share: %+v", v)
	}
	guardian := thKillShare(t, "guardian", g, msg, set, 2)
	v = VerifyThreshold(map[string]any{"shares": []any{guardian}}, msg, set, jsNumber(2), base)
	if !v.OK || v.Count != 2 || len(v.Roles) != 2 || v.Roles[0] != "guardian" || v.Roles[1] != "agent" {
		t.Fatalf("the baseline plus a guardian share: %+v", v)
	}
}

func TestP6xThresholdPqBaseline(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	pq, suite := p6xPqSuite(t)
	sig, _, err := SignWithSuite(suite, a, msg)
	if err != nil {
		t.Fatal(err)
	}
	// a role that registers the pq_pk: the PQ leaf counts with no holder_pq commitment
	reg := []any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": pq.Public}}
	base := &AgentLeafBaseline{Holder: a.Public, Sig: sig, Alg: "ml-dsa-65", AlgPresent: true}
	if v := VerifyThreshold(nil, msg, reg, jsNumber(1), base); !v.OK || v.Count != 1 {
		t.Fatalf("registered pq_pk: %+v", v)
	}
	// no registered pq_pk: the leaf's pq_pk must be the one its holder_pq commits to
	plain := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	bound := &AgentLeafBaseline{Holder: a.Public, Sig: sig, Alg: "ml-dsa-65", AlgPresent: true, PqPk: pq.Public, HolderPq: holderPqCommitment(pq.Public), HasHolderPq: true}
	if v := VerifyThreshold(nil, msg, plain, jsNumber(1), bound); !v.OK || v.Count != 1 {
		t.Fatalf("committed pq_pk: %+v", v)
	}
	unbound := &AgentLeafBaseline{Holder: a.Public, Sig: sig, Alg: "ml-dsa-65", AlgPresent: true, PqPk: pq.Public}
	if v := VerifyThreshold(nil, msg, plain, jsNumber(1), unbound); v.OK || v.Count != 0 {
		t.Fatalf("no commitment: %+v", v)
	}
	wrong := &AgentLeafBaseline{Holder: a.Public, Sig: sig, Alg: "ml-dsa-65", AlgPresent: true, PqPk: pq.Public, HolderPq: holderPqCommitment(thKillPq(7)), HasHolderPq: true}
	if v := VerifyThreshold(nil, msg, plain, jsNumber(1), wrong); v.OK || v.Count != 0 {
		t.Fatalf("another commitment: %+v", v)
	}
	if thresholdBaselineSigOk(unbound, a.Public, "", false, msg) {
		t.Fatal("an unbound PQ key never verifies a baseline")
	}
	if !thresholdBaselineSigOk(bound, a.Public, "", false, msg) {
		t.Fatal("a committed PQ key verifies the baseline")
	}
}

func TestP6xThresholdVerifierLeafBaseline(t *testing.T) {
	a := thSeedKey(t, 1)
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	one := 1
	v, err := CreateThresholdVerifier(ThresholdVerifierOpts{SignerSet: set, T: &one})
	if err != nil {
		t.Fatal(err)
	}
	pcactn := map[string]any{"cap_chain": []any{map[string]any{"holder": a.Public}}, "x": "y"}
	msg, err := ThresholdMessage(pcactn)
	if err != nil {
		t.Fatal(err)
	}
	pcactn["sig"] = p6xBareSig(t, a, msg)
	r := v.Verify(pcactn, map[string]any{})
	if !r.Enforced || !r.OK || r.T != 1 || r.Reason != "" {
		t.Fatalf("the PCActn leaf signature is the agent's effective-t=1 share: %+v", r)
	}
	if l := v.Assurance(); l.Level != "multisig" {
		t.Fatalf("default scheme: %+v", l)
	}
}
