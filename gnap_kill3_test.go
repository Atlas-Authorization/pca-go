package pca

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestN3wGnapToPlainDropsEveryNonFiniteNumber(t *testing.T) {
	for _, v := range []any{math.Inf(1), math.Inf(-1), math.NaN(), jsNumber(math.Inf(1)), jsNumber(math.Inf(-1)), json.Number("abc")} {
		if got := gnapToPlain(v); got != nil {
			t.Errorf("%v must become null, got %v", v, got)
		}
	}
	if got := gnapToPlain(jsNumber(2.5)); got != any(jsNumber(2.5)) {
		t.Errorf("a finite number is kept: %v", got)
	}
}

func TestN3wGnapAuthorizeActionReadsAMissingVerbAndResourceAsAbsent(t *testing.T) {
	g := killFixGrant(t)
	out, err := GnapAuthorizeAction([]any{g.Grant}, map[string]any{}, GnapVerifyOptions{})
	if err != nil || out["allowed"] != false || out["reason"] != "root authority denies: no predicate permits undefined on undefined" {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestN3wGnapVerifyRequestRefusesANonNumericCreated(t *testing.T) {
	k := killFixKey("n3w-gnap-client")
	hj := `{"alg":"EdDSA","typ":"` + gnapJwsdTyp + `","htm":"POST","uri":"https://rs.example/x","created":"soon"}`
	prot := b64.EncodeToString([]byte(hj))
	jws := prot + ".." + b64.EncodeToString(k.Sign([]byte(prot+".")))
	out, err := GnapVerifyRequest(GnapVerifyRequestArgs{DetachedJWS: jws, Body: GnapNoContent, Holder: k.Public, Htm: "POST", URI: "https://rs.example/x",
		ReplayUnchecked: true})
	if err != nil || out["ok"] != false || out["reason"] != "missing or malformed created" {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestN3wGnapSignerSetHashReadsAMissingRoleAsUndefined(t *testing.T) {
	pk := killFixKey("n3w-set").Public
	hash := func(role any, has bool) []byte {
		m := map[string]any{"publicKey": pk}
		if has {
			m["role"] = role
		}
		h, err := gnapSignerSetHash([]any{m})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	missing, literal, null := hash(nil, false), hash("undefined", true), hash(nil, true)
	if !bytes.Equal(missing, literal) {
		t.Error("a missing role reads as the string undefined")
	}
	if bytes.Equal(missing, null) {
		t.Error("a missing role is not a null role")
	}
}

// n3wShareFix is a two-role set (agent, guardian); withPq registers an ML-DSA-65 key for the agent role.
func n3wShareFix(t *testing.T, withPq bool) (agent, guardian *KeyPair, pq *PqKeyPair, set []any) {
	t.Helper()
	agent, guardian = killFixKey("n3w-agent"), killFixKey("n3w-guardian")
	ae := map[string]any{"role": "agent", "publicKey": agent.Public}
	if withPq {
		var err error
		if pq, err = GeneratePqKeyPairFromSeed("ML-DSA-65", bytes.Repeat([]byte{3}, 32)); err != nil {
			t.Fatal(err)
		}
		ae["pq_pk"] = pq.Public
	}
	return agent, guardian, pq, []any{ae, map[string]any{"role": "guardian", "publicKey": guardian.Public}}
}

func n3wShare(t *testing.T, role string, key *KeyPair, set []any, extra map[string]any) map[string]any {
	t.Helper()
	s, err := gnapSignShare(role, key, []byte("m"), set, 1)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range extra {
		s[k] = v
	}
	return s
}

func TestN3wGnapThresholdNamesAShareWithAnUnregisteredPqKey(t *testing.T) {
	a, g, _, set := n3wShareFix(t, false)
	bad := n3wShare(t, "agent", a, set, map[string]any{"pq_pk": "someKey"})
	v := gnapVerifyThreshold([]any{bad}, []byte("m"), set, 1)
	if v["ok"] != false || v["reason"] != "share for role agent names a pq_pk that is not the key its role registers" || v["count"] != any(jsNumber(0)) {
		t.Fatalf("a pq_pk the role never registered: %v", v)
	}
	// a rejected share does not stop the later ones from counting
	good := n3wShare(t, "guardian", g, set, nil)
	v = gnapVerifyThreshold([]any{bad, good}, []byte("m"), set, 1)
	if v["ok"] != true || v["count"] != any(jsNumber(1)) {
		t.Fatalf("later share: %v", v)
	}
}

func TestN3wGnapThresholdComparesASharePqKeyToTheRegisteredOne(t *testing.T) {
	a, _, pq, set := n3wShareFix(t, true)
	// the registered key: the share passes the key check and fails only on its (ed25519-only) signature
	same := n3wShare(t, "agent", a, set, map[string]any{"pq_pk": pq.Public})
	v := gnapVerifyThreshold([]any{same}, []byte("m"), set, 1)
	if v["ok"] != false || v["reason"] != "invalid signature for role agent" {
		t.Fatalf("registered key: %v", v)
	}
	other := n3wShare(t, "agent", a, set, map[string]any{"pq_pk": "someOtherKey"})
	v = gnapVerifyThreshold([]any{other}, []byte("m"), set, 1)
	if v["ok"] != false || v["reason"] != "share for role agent names a pq_pk that is not the key its role registers" {
		t.Fatalf("another key: %v", v)
	}
	notString := n3wShare(t, "agent", a, set, map[string]any{"pq_pk": jsNumber(5)})
	v = gnapVerifyThreshold([]any{notString}, []byte("m"), set, 1)
	if v["ok"] != false || v["reason"] != "share for role agent names a pq_pk that is not the key its role registers" {
		t.Fatalf("non-string key: %v", v)
	}
}

func TestN3wGnapThresholdSkipsAnUnknownAlgShareButCountsTheNext(t *testing.T) {
	a, g, _, set := n3wShareFix(t, false)
	bogus := n3wShare(t, "agent", a, set, map[string]any{"alg": "bogus"})
	good := n3wShare(t, "guardian", g, set, nil)
	v := gnapVerifyThreshold([]any{bogus, good}, []byte("m"), set, 1)
	if v["ok"] != true || v["count"] != any(jsNumber(1)) {
		t.Fatalf("got %v", v)
	}
}

func TestN3wGnapThresholdAcceptsAPurePqShareUnderTheRegisteredKey(t *testing.T) {
	a, _, pq, set := n3wShareFix(t, true)
	signed, err := gnapShareMessage("agent", []byte("m"), set, 1, "ml-dsa-65")
	if err != nil {
		t.Fatal(err)
	}
	sig, _, err := SignWithSuite(&SuiteOpts{Alg: "ml-dsa-65", Pq: pq}, a, signed)
	if err != nil {
		t.Fatal(err)
	}
	share := map[string]any{"role": "agent", "publicKey": a.Public, "alg": "ml-dsa-65", "sig": sig}
	v := gnapVerifyThreshold([]any{share}, []byte("m"), set, 1)
	if v["ok"] != true || v["count"] != any(jsNumber(1)) {
		t.Fatalf("got %v", v)
	}
}

func TestN3wGnapCompleteContinuationRefusesACosignerWithoutAKey(t *testing.T) {
	g := killFixGrant(t)
	set := []any{map[string]any{"role": "agent", "publicKey": g.Agent.Public},
		map[string]any{"role": "guardian", "publicKey": killFixKey("n3w-cosigner").Public}}
	params := map[string]any{"amount_cents": 500}
	digest, err := ParamsDigest(params)
	if err != nil {
		t.Fatal(err)
	}
	out, err := GnapCompleteContinuation(GnapContinuationArgs{Grant: g.Grant, Chain: []map[string]any{g.Grant},
		Plan:   []map[string]any{{"id": "n1", "verb": "refund", "resource": "orders/1", "params_digest": digest}},
		NodeID: "n1", Params: params, Counter: 1, Aud: killFixAud, NowMs: killFixNow, AgentLeaf: g.Agent, SignerSet: set, T: 2,
		Cosigns: []GnapCosign{{Role: "guardian"}}})
	if out != nil || err == nil || !strings.Contains(err.Error(), "a share needs the role's Ed25519 key") {
		t.Fatalf("got %v %v", out, err)
	}
}
