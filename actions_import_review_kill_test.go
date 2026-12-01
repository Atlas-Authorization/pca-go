package pca

import (
	"bytes"
	"testing"
)

func l7irDef() map[string]any {
	return map[string]any{"v": jsNumber(1), "kind": "pca-action-def", "verb": "a.b", "title": "t", "effects": []any{"read"},
		"resource": map[string]any{"type": "rt", "id": "*", "scope": "one"}, "params": map[string]any{}}
}

func l7irSuggested() map[string]any {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed", "suggested_by": map[string]any{"added": map[string]any{"traits": []any{"pca.destructive"}}}}
	return d
}

func l7irSeed() []byte { return bytes.Repeat([]byte{7}, 32) }

func l7irPins(t *testing.T, kid string, roles ...any) map[string]any {
	t.Helper()
	kp, err := KeyPairFromSeed(l7irSeed())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"keys": []any{map[string]any{"kid": kid, "pk": kp.Public, "roles": roles}}}
}

func l7irOpts(pins any) ActionConfirmOpts {
	return ActionConfirmOpts{Registry: coreRegistry, ReviewerKID: "rev-1", ReviewerSeed: l7irSeed(), Pins: pins, TS: jsNumber(100)}
}

func l7irCode(err error) string {
	if ce, ok := err.(*CodedError); ok {
		return ce.Code
	}
	return ""
}

func l7irConfirmed(t *testing.T, d map[string]any, o ActionConfirmOpts) map[string]any {
	t.Helper()
	out, err := ActionConfirmDef(d, o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestL7irVerifyNullAttestationIsMalformed(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "confirmed", "attestation": nil}
	res := ActionVerifyAttestation(d, coreRegistry, l7irPins(t, "rev-1", "reviewer"))
	if res["ok"] != false || res["reason"] != "malformed" || res["detail"] != "Cannot read properties of null (reading 'sig')" {
		t.Fatalf("got %v", res)
	}
}

func TestL7irVerifyMalformedDismissedEntryIsRefusedUpFront(t *testing.T) {
	pins := l7irPins(t, "rev-1", "reviewer")
	d := l7irConfirmed(t, l7irDef(), l7irOpts(pins))
	if res := ActionVerifyAttestation(d, coreRegistry, pins); res["ok"] != true {
		t.Fatalf("control: %v", res)
	}
	rv := aisShallow(d["review"].(map[string]any))
	att := aisShallow(rv["attestation"].(map[string]any))
	att["dismissed"] = []any{map[string]any{"trait": jsNumber(5), "reason": "r"}}
	rv["attestation"] = att
	bad := aisShallow(d)
	bad["review"] = rv
	res := ActionVerifyAttestation(bad, coreRegistry, pins)
	if res["reason"] != "malformed" || res["detail"] != "the attestation final_traits, dismissed, ts or reviewer_kid is malformed" {
		t.Fatalf("got %v", res)
	}
}

func TestL7irVerifyAcceptsAValidDismissal(t *testing.T) {
	pins := l7irPins(t, "rev-1", "reviewer")
	o := l7irOpts(pins)
	o.Dismissed = []any{map[string]any{"trait": "pca.destructive", "reason": "not needed"}}
	d := l7irConfirmed(t, l7irSuggested(), o)
	res := ActionVerifyAttestation(d, coreRegistry, pins)
	if res["ok"] != true || res["kid"] != "rev-1" {
		t.Fatalf("got %v", res)
	}
}

func TestL7irQueueOrdersEqualRiskByVerb(t *testing.T) {
	a, b := l7irDef(), l7irDef()
	a["verb"], b["verb"] = "a.b", "c.d"
	out, err := ActionReviewQueueOrder([]map[string]any{a, b}, coreRegistry)
	if err != nil || len(out) != 2 {
		t.Fatalf("got %v %v", out, err)
	}
	if out[0]["verb"] != "a.b" || out[1]["verb"] != "c.d" {
		t.Fatalf("order %v %v", out[0]["verb"], out[1]["verb"])
	}
}

func TestL7irPrepareReviewErrors(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed"}
	if _, err := ActionPrepareReview(d, coreRegistry, nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	d["title"] = "\xed\xa0\x80"
	if _, err := ActionPrepareReview(d, coreRegistry, nil); err == nil || err.Error() != "canonicalize: lone surrogate in string" {
		t.Fatalf("digest error: %v", err)
	}
	e := l7irDef()
	e["review"] = map[string]any{"state": "unreviewed"}
	e["effects"] = []any{"bogus"}
	if _, err := ActionPrepareReview(e, coreRegistry, nil); err == nil || err.Error() != `unknown effect "bogus"` {
		t.Fatalf("implied error: %v", err)
	}
}

func TestL7irConfirmRefusals(t *testing.T) {
	pins := l7irPins(t, "rev-1", "reviewer")
	// a trait dismissed twice
	o := l7irOpts(nil)
	o.Dismissed = []any{map[string]any{"trait": "pca.destructive", "reason": "r"}, map[string]any{"trait": "pca.destructive", "reason": "r"}}
	if _, err := ActionConfirmDef(l7irSuggested(), o); err == nil || err.Error() != "trait 'pca.destructive' is dismissed twice" || l7irCode(err) != "bad_confirm" {
		t.Fatalf("twice: %v", err)
	}
	// an unknown effect
	e := l7irDef()
	e["effects"] = []any{"bogus"}
	if _, err := ActionConfirmDef(e, l7irOpts(nil)); err == nil || err.Error() != `unknown effect "bogus"` {
		t.Fatalf("implied: %v", err)
	}
	// a registry whose closure is broken: the closure error, not a suggestion error
	broken := Registry{"t.one": {ID: "t.one", Implies: []string{"t.ghost"}, Floor: mkProfile(Profile{})}, "t.two": {ID: "t.two", Floor: mkProfile(Profile{})}}
	s := l7irDef()
	s["traits"] = []any{"t.two"}
	o = l7irOpts(nil)
	o.Registry, o.FinalTraits = broken, []string{"t.one"}
	if _, err := ActionConfirmDef(s, o); err == nil || err.Error() != "unknown_trait: unknown trait 't.ghost'" {
		t.Fatalf("closure: %v", err)
	}
	// the first shown trait is final, the second is neither final nor dismissed
	reg := Registry{"t.a": {ID: "t.a", Floor: mkProfile(Profile{})}, "t.b": {ID: "t.b", Floor: mkProfile(Profile{})}}
	two := l7irDef()
	two["traits"] = []any{"t.a", "t.b"}
	o = l7irOpts(nil)
	o.Registry, o.FinalTraits = reg, []string{"t.a"}
	if _, err := ActionConfirmDef(two, o); l7irCode(err) != "undismissed_suggestion" {
		t.Fatalf("undismissed: %v", err)
	}
	// a pinned key that is unknown, or not a reviewer
	o = l7irOpts(l7irPins(t, "other", "reviewer"))
	if _, err := ActionConfirmDef(l7irDef(), o); err == nil || err.Error() != "key 'rev-1' is not pinned with the reviewer role" || l7irCode(err) != "not_reviewer" {
		t.Fatalf("unknown kid: %v", err)
	}
	o = l7irOpts(l7irPins(t, "rev-1", "publisher"))
	if _, err := ActionConfirmDef(l7irDef(), o); err == nil || err.Error() != "key 'rev-1' is not pinned with the reviewer role" || l7irCode(err) != "not_reviewer" {
		t.Fatalf("not a reviewer: %v", err)
	}
	// a seed of the wrong length is an error whether or not the pins are checked
	o = l7irOpts(pins)
	o.ReviewerSeed = []byte{1, 2, 3}
	if _, err := ActionConfirmDef(l7irDef(), o); err == nil || err.Error() != "an Ed25519 seed is 32 bytes" {
		t.Fatalf("pinned bad seed: %v", err)
	}
	o = l7irOpts(nil)
	o.ReviewerSeed = []byte{1, 2, 3}
	if _, err := ActionConfirmDef(l7irDef(), o); err == nil || err.Error() != "an Ed25519 seed is 32 bytes" {
		t.Fatalf("bad seed: %v", err)
	}
}

func TestL7irConfirmDigestFailures(t *testing.T) {
	const lone = "canonicalize: lone surrogate in string"
	// the def cannot be digested
	d := l7irDef()
	d["title"] = "\xed\xa0\x80"
	if _, err := ActionConfirmDef(d, l7irOpts(nil)); err == nil || err.Error() != lone {
		t.Fatalf("def digest: %v", err)
	}
	// the def digest is reported ahead of a registry that cannot be digested (a different failure)
	hugeBlast := Registry{"t.a": {ID: "t.a", Floor: Profile{Rev: "reversible", Blast: 1 << 60}}}
	o := l7irOpts(nil)
	o.Registry = hugeBlast
	if _, err := ActionConfirmDef(d, o); err == nil || err.Error() != lone {
		t.Fatalf("def digest before registry digest: %v", err)
	}
	// the registry cannot be digested
	badCard := Registry{"t.a": {ID: "t.a", Floor: mkProfile(Profile{}), Card: "\xed\xa0\x80"}}
	o = l7irOpts(nil)
	o.Registry = badCard
	if _, err := ActionConfirmDef(l7irDef(), o); err == nil || err.Error() != lone {
		t.Fatalf("registry digest: %v", err)
	}
	// the schema verb cannot be derived: the registry's closure over every trait is broken though the final set is sound
	broken := Registry{"t.one": {ID: "t.one", Implies: []string{"t.ghost"}, Floor: mkProfile(Profile{})}, "t.two": {ID: "t.two", Floor: mkProfile(Profile{})}}
	o = l7irOpts(nil)
	o.Registry, o.FinalTraits = broken, []string{"t.two"}
	if _, err := ActionConfirmDef(l7irDef(), o); err == nil || err.Error() != "unknown_trait: unknown trait 't.ghost'" {
		t.Fatalf("schema verb: %v", err)
	}
}
