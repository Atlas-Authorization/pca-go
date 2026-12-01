package pca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

// The signature covers the dismissals sorted by trait, so a confirmation that lists them in another order still verifies.
func TestP7xConfirmationDismissalsAreSortedBeforeVerifying(t *testing.T) {
	reg := Registry{"t.one": {ID: "t.one", Floor: mkProfile(Profile{})}, "t.a": {ID: "t.a", Floor: mkProfile(Profile{})},
		"t.b": {ID: "t.b", Floor: mkProfile(Profile{})}}
	fl, err := reg.floorOf([]string{"t.one", "t.a", "t.b"})
	if err != nil {
		t.Fatal(err)
	}
	v := map[string]any{"verb": "a.b", "kind": "write", "params": map[string]any{}, "effects": []any{}, "traits": []any{"t.one", "t.a", "t.b"},
		"floors": fl.raw(), "reversibility": "reversible", "def": "w"}
	fd, err := factsDigest(v)
	if err != nil {
		t.Fatal(err)
	}
	td, err := traitsDigest(reg)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]any{"keys": []any{map[string]any{"kid": "rev-1", "pk": b64.EncodeToString(pub), "roles": []any{"reviewer"}}}}
	da := map[string]any{"trait": "t.a", "reason": "ra"}
	db := map[string]any{"trait": "t.b", "reason": "rb"}
	msg, ok := domainMessage(reviewDomain, map[string]any{"def_digest": "w", "traits_digest": td, "facts_digest": fd,
		"final_traits": []any{"t.one"}, "dismissed": []any{da, db}, "reviewer_kid": "rev-1", "ts": json.Number("100")})
	if !ok {
		t.Fatal("review message")
	}
	v["confirmation"] = map[string]any{"def_digest": "w", "traits_digest": td, "facts_digest": fd, "final_traits": []any{"t.one"},
		"dismissed": []any{db, da}, "reviewer_kid": "rev-1", "ts": json.Number("100"), "sig": b64.EncodeToString(ed25519.Sign(priv, msg))}
	if got := verbConfirmationError(v, reg, pins); got != "" {
		t.Fatalf("unsorted dismissals: %q", got)
	}
}
