package pca

import (
	"strings"
	"testing"
)

func ixPfKillBody() map[string]any {
	return map[string]any{
		"v": 1.0, "kind": "pca-intent-profile", "profile_id": "p1", "version": 1.0,
		"scope":      map[string]any{},
		"standing":   map[string]any{"deny": []any{}, "permit": []any{}},
		"prior":      map[string]any{"observations": []any{}, "maps": []any{}},
		"expires_at": 100.0,
		"revocation": map[string]any{"epoch_uri": "https://example.test/epoch"},
	}
}

func ixPfKillSeed() string { return b64.EncodeToString(fill(32, 9)) }

func ixPfKillSigned(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	out, err := ixTry(func() any { return ixSignIntentProfile(body, ixPfKillSeed()) })
	if err != nil {
		t.Fatal(err)
	}
	return out.(map[string]any)
}

func ixPfKillWith(m map[string]any, kv ...any) map[string]any {
	c := map[string]any{}
	for k, v := range m {
		c[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		c[kv[i].(string)] = kv[i+1]
	}
	return c
}

func ixPfKillStrings(n int) []any {
	l := make([]any, n)
	for i := range l {
		l[i] = "s"
	}
	return l
}

func TestIntentProfileKillShapeRefusals(t *testing.T) {
	if got := ixProfileShapeError(5, false); got != "profile is not an object" {
		t.Fatalf("got %q", got)
	}
	signed := ixPfKillSigned(t, ixPfKillBody())
	if r := ixVerifyIntentProfile(signed, nil); r["ok"] != true {
		t.Fatalf("a freshly signed profile verifies: %v", r)
	}
	body := ixPfKillSigned(t, ixPfKillBody())
	delete(body, "sig")
	if got := ixProfileShapeError(ixPfKillWith(body, "scope", map[string]any{"sites": ixPfKillStrings(256)}), false); got != "" {
		t.Fatalf("256 sites are allowed: %q", got)
	}
	if got := ixProfileShapeError(ixPfKillWith(body, "scope", map[string]any{"sites": ixPfKillStrings(257)}), false); got != "scope.sites must be a list of strings" {
		t.Fatalf("257 sites are refused: %q", got)
	}
	rule := map[string]any{"verb": "x"}
	rules := func(n int) []any {
		l := make([]any, n)
		for i := range l {
			l[i] = rule
		}
		return l
	}
	if got := ixProfileShapeError(ixPfKillWith(body, "standing", map[string]any{"deny": rules(256), "permit": []any{}}), false); got != "" {
		t.Fatalf("256 deny rules are allowed: %q", got)
	}
	if got := ixProfileShapeError(ixPfKillWith(body, "standing", map[string]any{"deny": rules(257), "permit": []any{}}), false); got != "standing.deny must be at most 256 predicates" {
		t.Fatalf("257 deny rules are refused: %q", got)
	}
}

func TestIntentProfileKillSignRefusesAShortSeed(t *testing.T) {
	_, err := ixTry(func() any { return ixSignIntentProfile(ixPfKillBody(), "short") })
	if err == nil || !strings.Contains(err.Error(), "secret key must be a 32-byte seed") {
		t.Fatalf("got %v", err)
	}
}

func TestIntentProfileKillVerifySuiteBinding(t *testing.T) {
	signed := ixPfKillSigned(t, ixPfKillBody())
	noPk := ixVerifyIntentProfile(ixPfKillWith(signed, "alg", FrostHybridGroupAlg), nil)
	if noPk["ok"] != false || noPk["reason"] != "malformed profile: canonicalize: unsupported type undefined" {
		t.Fatalf("a hybrid suite without pq_pk is malformed: %v", noPk)
	}
	odd := ixVerifyIntentProfile(ixPfKillWith(signed, "alg", FrostHybridGroupAlg, "pq_pk", 1e300, "pq_sig", "x"), nil)
	if odd["ok"] != false || odd["reason"] != "malformed profile: the profile is not canonicalizable" {
		t.Fatalf("an uncanonicalizable bound body is malformed, not a bad signature: %v", odd)
	}
}

func TestIntentProfileKillAppliesRefusesANonListScope(t *testing.T) {
	p := map[string]any{"expires_at": 100.0, "scope": map[string]any{"sites": "not-a-list"}}
	_, err := ixTry(func() any { return ixProfileApplies(p, map[string]any{"now": 1.0}) })
	if err == nil || !strings.Contains(err.Error(), "scope.sites is not iterable") {
		t.Fatalf("got %v", err)
	}
}
