package pca

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func thKillPq(b byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func thKillShare(t *testing.T, role string, k *KeyPair, msg []byte, set []any, tt int) map[string]any {
	t.Helper()
	s, err := SignThresholdShare(role, k, msg, set, tt, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestThresholdVerifyKillRoleAndPqKeyShape(t *testing.T) {
	if thresholdAsRole("bogus") != "" || thresholdAsRole(5.0) != "" || thresholdAsRole("agent") != "agent" || thresholdAsRole("guardian") != "guardian" {
		t.Fatal("only the three registered roles are roles")
	}
	if !thresholdIsPqPkOfSomeSuite(thKillPq(1)) {
		t.Fatal("a key of a registered PQ length is a PQ key")
	}
	if thresholdIsPqPkOfSomeSuite(base64.RawURLEncoding.EncodeToString(make([]byte, 33))) || thresholdIsPqPkOfSomeSuite(5.0) {
		t.Fatal("other lengths and non-strings are not PQ keys")
	}
}

func TestThresholdVerifyKillSignerSetValidation(t *testing.T) {
	a, g := thSeedKey(t, 1), thSeedKey(t, 2)
	msg := []byte("m")
	cases := map[string]struct {
		set    []any
		reason string
	}{
		"bad key":        {[]any{map[string]any{"role": "agent", "publicKey": "abc"}}, "malformed signer set"},
		"non-string key": {[]any{map[string]any{"role": "agent", "publicKey": 5.0}}, "malformed signer set"},
		"two keys":       {[]any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "agent", "publicKey": g.Public}}, "signer set registers more than one key for role agent"},
		"dup same pq":    {[]any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "agent", "publicKey": a.Public}}, "only 0 distinct valid key(s), need 1"},
		"dup pq differs": {[]any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(1)}, map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(2)}}, "malformed signer set (pq_pk)"},
		"dup pq vs none": {[]any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(1)}, map[string]any{"role": "agent", "publicKey": a.Public}}, "malformed signer set (pq_pk)"},
		"dup same pq ok": {[]any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(1)}, map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(1)}}, "only 0 distinct valid key(s), need 1"},
		"bad pq":         {[]any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": "abc"}}, "malformed signer set (pq_pk)"},
	}
	for name, c := range cases {
		if v := VerifyThreshold(nil, msg, c.set, jsNumber(1), nil); v.OK || v.Reason != c.reason {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestThresholdVerifyKillRegisteredPqNeedsPqShare(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(1)}}
	sh := thKillShare(t, "agent", a, msg, set, 1)
	v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Count != 0 || v.Reason != "invalid signature for role agent" {
		t.Fatalf("an Ed25519 share cannot satisfy a role that registers a PQ key: %+v", v)
	}
}

func TestThresholdVerifyKillShareLoop(t *testing.T) {
	a, g := thSeedKey(t, 1), thSeedKey(t, 2)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": g.Public}}
	agent, guardian := thKillShare(t, "agent", a, msg, set, 2), thKillShare(t, "guardian", g, msg, set, 2)
	// a repeated key is skipped, not the end of the list
	v := VerifyThreshold(map[string]any{"shares": []any{agent, agent, guardian}}, msg, set, jsNumber(2), nil)
	if !v.OK || v.Count != 2 {
		t.Fatalf("got %+v", v)
	}
	// a share under a key not registered for its role never counts, however well it is signed
	other := thSeedKey(t, 9)
	forged := thKillShare(t, "guardian", other, msg, set, 1)
	v = VerifyThreshold(map[string]any{"shares": []any{forged}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Count != 0 || v.Reason != "share for role guardian uses a key not registered for that role" {
		t.Fatalf("got %+v", v)
	}
}

func TestThresholdVerifierKillVerifyPaths(t *testing.T) {
	// requiredT alone (no fixed t) decides the threshold
	v, err := CreateThresholdVerifier(ThresholdVerifierOpts{SignerSet: []any{}, RequiredT: func(map[string]any, map[string]any) int { return 2 }})
	if err != nil {
		t.Fatal(err)
	}
	r := v.Verify(map[string]any{}, map[string]any{})
	if !r.Enforced || r.OK || r.T != 2 || r.Reason != "only 0 distinct valid key(s), need 2" {
		t.Fatalf("got %+v", r)
	}
}
