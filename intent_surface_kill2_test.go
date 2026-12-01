package pca

import (
	"strings"
	"testing"
)

func n6uKey(t *testing.T) *KeyPair {
	t.Helper()
	k, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestN6uIntentSignStatementUnnormalizable(t *testing.T) {
	_, err := SignIntentStatement(map[string]any{"principal": n6uKey(t).Public, "x": make(chan int)}, n6uKey(t), nil)
	if err == nil || strings.HasPrefix(err.Error(), "signIntentStatement: ") {
		t.Fatalf("a body that cannot be normalised is refused as it is: %v", err)
	}
}

func TestN6uIntentSignMapAttestation(t *testing.T) {
	key := n6uKey(t)
	m := intentKillMap()
	if _, err := SignIntentMapAttestation(m, nil, 1, nil); err == nil || err.Error() != "signIntentMapAttestation: a key is required" {
		t.Errorf("no key: %v", err)
	}
	if a, err := SignIntentMapAttestation(map[string]any{"x": make(chan int)}, key, 1, nil); err == nil || a != nil || strings.HasPrefix(err.Error(), "signIntentMapAttestation: ") {
		t.Errorf("unnormalisable map: %v %v", a, err)
	}
	bad := intentKillMap()
	bad["kind"] = "other"
	if _, err := SignIntentMapAttestation(bad, key, 1, nil); err == nil || err.Error() != "signIntentMapAttestation: not an intent map v1" {
		t.Errorf("bad shape: %v", err)
	}
	if _, err := SignIntentMapAttestation(m, key, -1, nil); err == nil || err.Error() != "signIntentMapAttestation: signedAt must be a non-negative safe integer" {
		t.Errorf("negative signedAt: %v", err)
	}
	// a map the canonical form cannot hold (a 16-digit fraction) has no digest, and the digest error comes back as it is
	un := intentKillMap()
	un["x"] = 0.1234567890123456
	nn, nerr := normObj(un)
	if nerr != nil {
		t.Fatal(nerr)
	}
	_, want := IntentMapDigest(nn)
	if want == nil {
		t.Fatal("the fixture must have no canonical digest")
	}
	if a, err := SignIntentMapAttestation(un, key, 1, nil); err == nil || a != nil || err.Error() != want.Error() {
		t.Errorf("digest error: %v %v, want %v", a, err, want)
	}
	for _, at := range []int64{0, 1700000000000} {
		a, err := SignIntentMapAttestation(m, key, at, nil)
		if err != nil || a == nil {
			t.Fatalf("signedAt %d: %v", at, err)
		}
		if r := VerifyIntentMapAttestation(a, nil, m); r["ok"] != true {
			t.Errorf("signedAt %d does not verify: %v", at, r)
		}
	}
}

func TestN6uIntentVerifyMapAttestationGates(t *testing.T) {
	key := n6uKey(t)
	good, err := SignIntentMapAttestation(intentKillMap(), key, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := VerifyIntentMapAttestation(good, nil); r["ok"] != true {
		t.Fatalf("a signed attestation verifies: %v", r)
	}
	with := func(f func(a map[string]any)) map[string]any {
		a := map[string]any{}
		for k, v := range good {
			a[k] = v
		}
		f(a)
		return a
	}
	for _, c := range []struct {
		name string
		a    any
		want string
	}{
		{"not an object", "x", "not an intent map attestation v1"},
		{"wrong version", with(func(a map[string]any) { a["v"] = jsNumber(2) }), "not an intent map attestation v1"},
		{"bad digest", with(func(a map[string]any) { a["map_digest"] = "abc" }), "map_digest is not canonical base64url (32 bytes)"},
		{"missing ref", with(func(a map[string]any) { delete(a, "intent_ref") }), "intent_ref must be null or canonical base64url (32 bytes)"},
		{"bad ref", with(func(a map[string]any) { a["intent_ref"] = "abc" }), "intent_ref must be null or canonical base64url (32 bytes)"},
	} {
		if r := VerifyIntentMapAttestation(c.a, nil); r["ok"] != false || r["reason"] != c.want {
			t.Errorf("%s: %v", c.name, r)
		}
	}
}

func TestN6uIntentDecideBindingSessions(t *testing.T) {
	d := B64u(make([]byte, 32))
	salt := B64u([]byte("0123456789abcdef0123456789abcdef"))
	intent := map[string]any{"ref": d, "map_digest": d, "goal_salt": salt}
	grantFor := func(c string, err error) map[string]any {
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"caveats": []any{map[string]any{"type": "envelope", "goal_commit": c}}}
	}
	v1, err := IntentGoalCommit(d, d, salt)
	g1 := grantFor(v1, err)
	v2, err := intentGoalCommitV2("sess", d, salt, false)
	g2 := grantFor(v2, err)
	v2c, err := intentGoalCommitV2("sess", d, salt, true)
	g2c := grantFor(v2c, err)
	p := &IntentPolicy{}
	for _, c := range []struct {
		name          string
		grant         map[string]any
		session, form string
		want          string
	}{
		{"v1 commit, no session", g1, "", "", "pass"},
		{"v2 commit", g2, "sess", "", "pass"},
		{"v2c commit", g2c, "sess", mapFormCommit, "pass"},
		{"v2 commit does not open under the v2c form", g2, "sess", mapFormCommit, "fail"},
		{"v2c commit does not open under the plain form", g2c, "sess", "", "fail"},
		{"v1 commit does not open a session", g1, "sess", "", "fail"},
		{"v2 commit does not open without the session", g2, "", "", "fail"},
	} {
		if r := DecideIntentBinding(intent, c.grant, p, c.session, c.form); r["status"] != c.want {
			t.Errorf("%s: %v", c.name, r)
		}
	}
	// a slot present with an inactive policy still needs the envelope commitment in the grant
	r := DecideIntentBinding(map[string]any{}, map[string]any{}, p, "", "")
	if r["status"] != "fail" || r["reason"] != "the root grant carries no envelope goal commitment to bind the intent to" {
		t.Errorf("slot without a commitment: %v", r)
	}
}

func TestN6uIntentIsLabelKey(t *testing.T) {
	d := B64u(make([]byte, 32))
	mk := func(site, kid string) map[string]any { return map[string]any{"site": site, "kid": kid, "pk": d} }
	with := func(k string, v any) map[string]any { m := mk("s", "k"); m[k] = v; return m }
	for _, c := range []struct {
		name string
		v    any
		want bool
	}{
		{"minimal", mk("s", "k"), true},
		{"site at the bound", mk(strings.Repeat("a", 256), "k"), true},
		{"site past the bound", mk(strings.Repeat("a", 257), "k"), false},
		{"kid at the bound", mk("s", strings.Repeat("a", 64)), true},
		{"kid past the bound", mk("s", strings.Repeat("a", 65)), false},
		{"empty site", mk("", "k"), false},
		{"empty kid", mk("s", ""), false},
		{"extra member", with("x", 1.0), false},
		{"missing pk", map[string]any{"site": "s", "kid": "k"}, false},
		{"short pk", with("pk", "abc"), false},
		{"pq_pk", with("pq_pk", "abc"), true},
		{"empty pq_pk", with("pq_pk", ""), false},
		{"numeric pq_pk", with("pq_pk", 5.0), false},
		{"not an object", "x", false},
	} {
		if got := IsLabelKey(c.v); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestN6uIntentQueryCovers(t *testing.T) {
	if QueryCovers(nil, map[string]any{"a": 1.0}) || QueryCovers(map[string]any{"a": 1.0}, nil) {
		t.Error("a nil query or filter covers nothing")
	}
	if !QueryCovers(map[string]any{"a": 1.0}, map[string]any{"a": 1.0, "b": 2.0}) || QueryCovers(map[string]any{"a": 1.0}, map[string]any{"a": 2.0}) {
		t.Error("equal scalars")
	}
}

func TestN6uIntentSignProfileNeedsKey(t *testing.T) {
	_, err := SignIntentProfile(map[string]any{}, nil, nil)
	if err == nil || err.Error() != "signIntentProfile: a key is required" {
		t.Fatalf("%v", err)
	}
}
