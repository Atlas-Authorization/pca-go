package pca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

// lane8ConfirmedVerb is a verb with a valid signed confirmation at ts 100 under a reviewer key with the given extra pin members.
func lane8ConfirmedVerb(t *testing.T, reg Registry, keyExtra map[string]any) (map[string]any, map[string]any) {
	t.Helper()
	fl, err := reg.floorOf([]string{"t.one"})
	if err != nil {
		t.Fatal(err)
	}
	v := map[string]any{"verb": "a.b", "kind": "write", "params": map[string]any{}, "effects": []any{}, "traits": []any{"t.one"},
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
	key := map[string]any{"kid": "rev-1", "pk": b64.EncodeToString(pub), "roles": []any{"reviewer"}}
	for k, x := range keyExtra {
		key[k] = x
	}
	pins := map[string]any{"keys": []any{key}}
	msg, ok := domainMessage(reviewDomain, map[string]any{"def_digest": "w", "traits_digest": td, "facts_digest": fd,
		"final_traits": []any{"t.one"}, "dismissed": []any{}, "reviewer_kid": "rev-1", "ts": json.Number("100")})
	if !ok {
		t.Fatal("review message")
	}
	v["confirmation"] = map[string]any{"def_digest": "w", "traits_digest": td, "facts_digest": fd, "final_traits": []any{"t.one"},
		"dismissed": []any{}, "reviewer_kid": "rev-1", "ts": json.Number("100"), "sig": b64.EncodeToString(ed25519.Sign(priv, msg))}
	return v, pins
}

func lane8ConfirmReg() Registry {
	return Registry{"t.one": {ID: "t.one", Floor: mkProfile(Profile{})}}
}

func TestLane8VerbConfirmationNotBeforeBoundary(t *testing.T) {
	reg := lane8ConfirmReg()
	for _, c := range []struct {
		nb   string
		want string
	}{{"99", ""}, {"100", ""}, {"101", "the confirmation time is outside the key validity"}} {
		v, pins := lane8ConfirmedVerb(t, reg, map[string]any{"not_before": json.Number(c.nb)})
		if got := verbConfirmationError(v, reg, pins); got != c.want {
			t.Errorf("not_before %s: %q, want %q", c.nb, got, c.want)
		}
	}
}

func TestLane8VerbConfirmationRegistryWithoutDigestIsMalformed(t *testing.T) {
	reg := lane8ConfirmReg()
	v, pins := lane8ConfirmedVerb(t, reg, nil)
	bad := Registry{"x": TraitDef{ID: "x", Card: "\xed\xa0\x80"}}
	got := verbConfirmationError(v, bad, pins)
	if len(got) < len("malformed confirmation: ") || got[:len("malformed confirmation: ")] != "malformed confirmation: " {
		t.Fatalf("a registry with no digest is a fault, not a registry mismatch: %q", got)
	}
}

func TestLane8ConfirmationWantedFacts(t *testing.T) {
	s := g06acNew(t)
	att := s.attest(t, "w", []any{}, nil)
	same, other := "fd", "other"
	if got := confirmationError(att, "w", &same, coreRegistry, s.pins, g06yes); got != "" {
		t.Fatalf("matching facts: %q", got)
	}
	if got := confirmationError(att, "w", &other, coreRegistry, s.pins, g06yes); got != "the verb facts differ from the facts the reviewer confirmed" {
		t.Fatalf("different facts: %q", got)
	}
	noFd := s.attest(t, "w", []any{}, nil)
	delete(noFd, "facts_digest")
	if got := confirmationError(noFd, "w", &same, coreRegistry, s.pins, g06yes); got != "the verb facts differ from the facts the reviewer confirmed" {
		t.Fatalf("no facts digest: %q", got)
	}
}

func TestLane8DefConfirmedFewerFinalTraits(t *testing.T) {
	s := g06acNew(t)
	d := map[string]any{"resource": map[string]any{"scope": "x"}, "params": map[string]any{}, "traits": []any{"a", "b"}}
	dg, err := defDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	td, _ := traitsDigest(coreRegistry)
	for _, final := range [][]string{{"a"}, {"a", "b", "c"}} {
		d["review"] = map[string]any{"state": "confirmed", "attestation": map[string]any{"def_digest": dg, "traits_digest": td, "facts_digest": "fd",
			"final_traits": anyStrs(final), "dismissed": []any{}, "reviewer_kid": s.kid, "ts": json.Number("100"),
			"sig": s.sign(t, dg, td, "fd", final, []any{})}}
		if defConfirmed(d, coreRegistry, s.pins) {
			t.Errorf("final traits %v confirmed a def declaring a and b", final)
		}
	}
}
