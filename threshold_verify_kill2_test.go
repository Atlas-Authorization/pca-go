package pca

import (
	"math"
	"strings"
	"testing"
)

func TestN6vThresholdFailuresCarryZeroCountAndEmptyRoles(t *testing.T) {
	a, g := thSeedKey(t, 1), thSeedKey(t, 2)
	msg := []byte("m")
	okSet := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	cases := map[string]struct {
		set []any
		t   any
		why string
	}{
		"bad key":     {[]any{map[string]any{"role": "agent", "publicKey": "abc"}}, jsNumber(1), "malformed signer set"},
		"bad pq":      {[]any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": "abc"}}, jsNumber(1), "malformed signer set (pq_pk)"},
		"two keys":    {[]any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "agent", "publicKey": g.Public}}, jsNumber(1), "signer set registers more than one key for role agent"},
		"two roles":   {[]any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": a.Public}}, jsNumber(1), "signer set registers one key under two roles"},
		"invalid t":   {okSet, jsNumber(4), "invalid threshold t=4 (must be 1, 2 or 3)"},
		"array t":     {okSet, []any{jsNumber(1), jsNumber(2)}, "invalid threshold t=<array> (must be 1, 2 or 3)"},
		"object t":    {okSet, map[string]any{"a": jsNumber(1)}, "invalid threshold t=<object> (must be 1, 2 or 3)"},
		"non-map set": {[]any{"x"}, jsNumber(1), "malformed signer set"},
	}
	for name, c := range cases {
		v := VerifyThreshold(nil, msg, c.set, c.t, nil)
		if v.OK || v.Count != 0 || v.Reason != c.why || v.Roles == nil || len(v.Roles) != 0 {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestN6vThresholdNonMapEntryDoesNotHideALaterOne(t *testing.T) {
	a := thSeedKey(t, 1)
	set := []any{"x", map[string]any{"role": "agent", "publicKey": a.Public}}
	if v := VerifyThreshold(nil, []byte("m"), set, jsNumber(1), nil); v.OK || v.Reason != "malformed signer set" {
		t.Fatalf("%+v", v)
	}
}

func TestN6vThresholdPartialFailureKeepsRoles(t *testing.T) {
	a, g := thSeedKey(t, 1), thSeedKey(t, 2)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": g.Public}}
	sh := map[string]any{"shares": []any{thKillShare(t, "agent", a, msg, set, 2)}}
	v := VerifyThreshold(sh, msg, set, jsNumber(2), nil)
	if v.OK || v.Count != 1 || strings.Join(v.Roles, ",") != "agent" || v.Reason != "only 1 distinct valid key(s), need 2" {
		t.Fatalf("%+v", v)
	}
}

func TestN6vThresholdMalformedSharesAreSkipped(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	good := thKillShare(t, "agent", a, msg, set, 1)
	for name, bad := range map[string]any{
		"not an object":  5.0,
		"role not text":  map[string]any{"role": 5.0, "publicKey": a.Public},
		"key not text":   map[string]any{"role": "agent", "publicKey": 5.0},
		"key missing":    map[string]any{"role": "agent"},
		"role missing":   map[string]any{"publicKey": a.Public},
		"nothing at all": map[string]any{},
	} {
		v := VerifyThreshold(map[string]any{"shares": []any{bad}}, msg, set, jsNumber(1), nil)
		if v.OK || v.Reason != "malformed share" {
			t.Errorf("%s alone: %+v", name, v)
		}
		v = VerifyThreshold(map[string]any{"shares": []any{bad, good}}, msg, set, jsNumber(1), nil)
		if !v.OK || v.Count != 1 {
			t.Errorf("%s then a good share: %+v", name, v)
		}
	}
}

func TestN6vThresholdRoleNotInSet(t *testing.T) {
	a, p := thSeedKey(t, 1), thSeedKey(t, 3)
	msg := []byte("m")
	set := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	sh := thKillShare(t, "principal", p, msg, set, 1)
	v := VerifyThreshold(map[string]any{"shares": []any{sh}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Reason != "role principal is not in the signer set" {
		t.Fatalf("a known role the set does not register: %+v", v)
	}
	bogus := map[string]any{"role": "bogus", "publicKey": p.Public}
	v = VerifyThreshold(map[string]any{"shares": []any{bogus}}, msg, set, jsNumber(1), nil)
	if v.OK || v.Reason != "role bogus is not in the signer set" {
		t.Fatalf("an unknown role: %+v", v)
	}
}

// An agent that registers a pq_pk cannot be satisfied by an Ed25519 leaf baseline, even a validly signed one.
func TestN6vThresholdBaselineNeedsPqWhenRegistered(t *testing.T) {
	a := thSeedKey(t, 1)
	msg := []byte("m")
	bare, err := SignPreparedShare("agent", a, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := &AgentLeafBaseline{Holder: a.Public, Sig: bare["sig"]}
	plain := []any{map[string]any{"role": "agent", "publicKey": a.Public}}
	if v := VerifyThreshold(nil, msg, plain, jsNumber(1), base); !v.OK || v.Count != 1 || strings.Join(v.Roles, ",") != "agent" {
		t.Fatalf("an Ed25519 leaf satisfies an agent with no pq_pk: %+v", v)
	}
	withPq := []any{map[string]any{"role": "agent", "publicKey": a.Public, "pq_pk": thKillPq(1)}}
	if v := VerifyThreshold(nil, msg, withPq, jsNumber(1), base); v.OK || v.Count != 0 {
		t.Fatalf("an Ed25519 leaf must not satisfy an agent that registers a pq_pk: %+v", v)
	}
	if thresholdSuiteHasPq(nil, false) || thresholdSuiteHasPq("no-such-suite", true) {
		t.Fatal("Ed25519 and an unknown suite carry no PQ half")
	}
}

func TestN6vThresholdVerifierMessageError(t *testing.T) {
	one := 1
	v, err := CreateThresholdVerifier(ThresholdVerifierOpts{SignerSet: []any{}, T: &one})
	if err != nil {
		t.Fatal(err)
	}
	r := v.Verify(map[string]any{"x": math.NaN()}, map[string]any{})
	if !r.Enforced || r.OK || r.T != 1 || !strings.HasPrefix(r.Reason, "threshold message error: ") {
		t.Fatalf("%+v", r)
	}
}
