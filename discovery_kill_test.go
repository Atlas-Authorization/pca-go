package pca

import (
	"strings"
	"testing"
)

// discovery.go ParseDiscoveryIntent: each schema_keys member is checked on its own.
func TestDiscoveryIntentSchemaKeyEntries(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"kid": "k", "alg": "ed25519", "pk": "p"}
	}
	parse := func(e any) error {
		_, err := ParseDiscoveryIntent(map[string]any{"versions": []any{jsNumber(1)}, "schema_keys": []any{e}})
		return err
	}
	if err := parse(good()); err != nil {
		t.Fatal(err)
	}
	withPq := good()
	withPq["pq_pk"] = "q"
	if err := parse(withPq); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(map[string]any){
		"kid":   func(m map[string]any) { delete(m, "kid") },
		"alg":   func(m map[string]any) { delete(m, "alg") },
		"pk":    func(m map[string]any) { delete(m, "pk") },
		"pq_pk": func(m map[string]any) { m["pq_pk"] = jsNumber(5) },
	} {
		m := good()
		mut(m)
		if err := parse(m); err == nil || !strings.Contains(err.Error(), "intent.schema_keys entries are") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := parse("x"); err == nil {
		t.Fatal("a non-object entry must refuse")
	}
}

// discovery.go EncodePcaNeed: a need whose header value passes 2048 bytes is refused.
func TestEncodePcaNeedTooLarge(t *testing.T) {
	var scopes []any
	for i := 0; i < 16; i++ {
		scopes = append(scopes, strings.Repeat(string(rune('a'+i)), 128))
	}
	need := map[string]any{"v": jsNumber(1), "kind": "scope", "verb": "v", "resource": strings.Repeat("r", 512), "scopes": scopes}
	if code := ValidateA2ANeed(need); code != "" {
		t.Fatalf("fixture invalid: %s", code)
	}
	if enc, err := EncodePcaNeed(need); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("%q %v", enc, err)
	}
}

// discovery.go DeriveActionScopes: no provider pin skips the check, a 256-byte scope is allowed, provider and digest are echoed.
func TestDeriveActionScopesKill(t *testing.T) {
	long := strings.Repeat("s", 256)
	act := func(scope string) map[string]any {
		return map[string]any{"confirmed": true, "def_digest": "dd",
			"upstream": map[string]any{"provider": "google", "scopes_min": []any{scope}}}
	}
	r := DeriveActionScopes(act("a.b"), nil, nil)
	if r["ok"] != true || r["provider"] != "google" || r["def_digest"] != "dd" {
		t.Fatalf("%v", r)
	}
	if r := DeriveActionScopes(act(long), nil, nil); r["ok"] != true {
		t.Fatalf("256-byte scope: %v", r)
	}
	if r := DeriveActionScopes(act(long+"s"), nil, nil); r["ok"] != false || r["code"] != "bad_scope" {
		t.Fatalf("257-byte scope: %v", r)
	}
	p := "google"
	if r := DeriveActionScopes(act("a"), &p, nil); r["ok"] != true {
		t.Fatalf("matching pin: %v", r)
	}
	q := "other"
	if r := DeriveActionScopes(act("a"), &q, nil); r["code"] != "provider_mismatch" {
		t.Fatalf("mismatching pin: %v", r)
	}
}
