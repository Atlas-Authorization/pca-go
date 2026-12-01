package pca

import (
	"reflect"
	"testing"
)

func TestP4xEffectiveAuthorityRefusesANullCaveat(t *testing.T) {
	if r, err := EffectiveAuthority([]any{map[string]any{"type": "max_hops", "n": jnum(2)}}); err != nil || r["maxHops"] != jsNumber(2) {
		t.Fatalf("precondition: %v %v", r, err)
	}
	for name, v := range map[string]any{"a null entry": []any{nil}, "not a list": "x"} {
		if r, err := EffectiveAuthority(v); err == nil || r != nil || err.Error() != "effectiveAuthority: the caveats are not a list of caveats" {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}

func TestP4xMeshMember(t *testing.T) {
	if v, ok := meshMember(map[string]any{"a": jnum(7)}, "a"); !ok || v != jnum(7) {
		t.Errorf("an object member: %v %v", v, ok)
	}
	if v, ok := meshMember(map[string]any{"a": jnum(7)}, "b"); ok || v != nil {
		t.Errorf("a missing member: %v %v", v, ok)
	}
	if v, ok := meshMember([]any{"x", "y"}, jnum(1)); !ok || v != "y" {
		t.Errorf("a list element: %v %v", v, ok)
	}
	for name, c := range map[string]any{"a string": "abc", "a number": jnum(5), "null": nil, "a bool": true} {
		if v, ok := meshMember(c, "0"); ok || v != nil {
			t.Errorf("%s has no members: %v %v", name, v, ok)
		}
	}
}

func p4xProofSizeFixture() (map[string]any, map[string]any) {
	hop := map[string]any{"head": jnum(0), "revocation": map[string]any{
		"cap":        map[string]any{"size": jnum(3), "lo": jnum(0), "hi": jnum(1)},
		"issuer_key": map[string]any{"size": jnum(3), "lo": jnum(2)}}}
	return map[string]any{"chain": []any{"c1"}, "action": map[string]any{"type": "x"}, "action_sig": "sig",
		"heads": []any{map[string]any{"domain": "d"}}, "rev_leaves": []any{"leafLo", "", "leafKey"}, "hops": []any{hop}}, hop
}

func TestP4xMeshProofSizeInlinesOnlyTruthyLeaves(t *testing.T) {
	p, hop := p4xProofSizeFixture()
	sz := func(x any) float64 {
		b, ok := strictBytes(x)
		if !ok {
			t.Fatalf("setup: %v has no canonical form", x)
		}
		return float64(len(b))
	}
	// the hop with the head and the truthy revocation leaves in place of their references; the empty leaf is left out
	full := copyMap(hop)
	full["head"] = p["heads"].([]any)[0]
	full["revocation"] = map[string]any{
		"cap":        map[string]any{"size": jnum(3), "lo": "leafLo"},
		"issuer_key": map[string]any{"size": jnum(3), "lo": "leafKey"}}
	r, err := MeshProofSize(p)
	if err != nil {
		t.Fatal(err)
	}
	want := sz(p["chain"]) + sz(p["action"]) + sz(p["action_sig"]) + sz(full)
	if r["uncompacted_bytes"] != jsNumber(want) {
		t.Fatalf("uncompacted_bytes = %v, want %v", r["uncompacted_bytes"], want)
	}
}

func TestP4xMeshProofSizeRefusesASizelessNodeReference(t *testing.T) {
	p, hop := p4xProofSizeFixture()
	delete(hop["revocation"].(map[string]any)["cap"].(map[string]any), "size")
	if r, err := MeshProofSize(p); err == nil || r != nil || err.Error() != "meshProofSize: not a mesh proof" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP4xCrossReferenceCommitNamesTheMissingMember(t *testing.T) {
	full := func() map[string]any {
		return map[string]any{"action_digest": "d", "fromGuardian": "a", "toGuardian": "b", "nonce": "n", "at": jnum(1)}
	}
	if c, err := CrossReferenceCommit(full()); err != nil || c == "" {
		t.Fatalf("precondition: %q %v", c, err)
	}
	for _, member := range []string{"action_digest", "fromGuardian", "toGuardian", "nonce", "at"} {
		x := full()
		delete(x, member)
		if c, err := CrossReferenceCommit(x); err == nil || c != "" || err.Error() != "crossReferenceCommit: missing "+member {
			t.Errorf("%s: %q %v", member, c, err)
		}
	}
}

func TestP4xAnchorCrossReferenceNormalisesTheSequence(t *testing.T) {
	k := killFixKey("p4x-domain")
	for name, seq := range map[string]any{"float64": float64(5), "int": 5, "int64": int64(5)} {
		a, err := AnchorCrossReference(k, "c", seq)
		if err != nil || a["seq"] != jsNumber(5) {
			t.Errorf("%s: %v %v", name, a, err)
		}
	}
}

func TestP4xTranslateRefusesAGuardianThatHasNoCanonicalForm(t *testing.T) {
	root, err := MintRoot(killFixKey("p4x-principal"), killFixKey("p4x-holder").Public, []any{}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	args := TranslateArgs{FromGuardian: "a", ToGuardian: "b", Bridge: killFixKey("p4x-bridge"), IssuedAt: 1}
	if tc, err := TranslateCapability([]any{root}, args); err != nil || tc == nil {
		t.Fatalf("precondition: %v", err)
	}
	args.FromGuardian = "\xed\xa0\x80"
	tc, err := TranslateCapability([]any{root}, args)
	if tc != nil || err == nil || err.Error() != "translateCapability: the translation is not canonical JSON" {
		t.Fatalf("%v %v", tc, err)
	}
}

func TestP4xVerifyTranslatedRefusesAGuardianThatHasNoCanonicalForm(t *testing.T) {
	tc := n4yTranslated(t, []any{})
	tc["fromGuardian"] = "\xed\xa0\x80"
	res := VerifyTranslatedCapability(tc)
	if res["ok"] != false || res["reason"] != meshMalformedTranslated {
		t.Fatalf("%v", res)
	}
}

// A pinned root issuer that is not a string equals no issuer, not the empty issuer.
func TestP4xVerifyTranslatedNonStringRootPinMatchesNoIssuer(t *testing.T) {
	root := map[string]any{"id": "x", "issuer": "", "holder": "h", "body_digest": "d", "sig": "s", "caveats": []any{}}
	tc := map[string]any{"source": []any{root}, "fromGuardian": "a", "toGuardian": "b", "bridge": "br",
		"source_tip": "t", "sig": "s", "caveats": []any{}, "issued_at": float64(1)}
	const mismatch = "source chain: hop 0: root issuer is not the expected principal"
	if res := VerifyTranslatedCapability(tc, map[string]any{"rootIssuer": ""}); res["ok"] != false || res["reason"] == mismatch {
		t.Fatalf("precondition: an empty pin matches the empty issuer: %v", res)
	}
	if res := VerifyTranslatedCapability(tc, map[string]any{"rootIssuer": float64(5)}); res["ok"] != false || res["reason"] != mismatch {
		t.Fatalf("a non-string pin: %v", res)
	}
}

func TestP4xVerifiersAreTotalOverAPanic(t *testing.T) {
	defer func() { meshVerifyFault = nil }()
	meshVerifyFault = func() { panic("boom") }
	res := VerifyTranslatedCapability(map[string]any{})
	if !reflect.DeepEqual(res, map[string]any{"ok": false, "reason": meshMalformedTranslated}) {
		t.Errorf("VerifyTranslatedCapability: %v", res)
	}
	res = VerifyCrossReference(map[string]any{}, map[string]any{})
	if !reflect.DeepEqual(res, map[string]any{"ok": false, "reason": "malformed cross-reference"}) {
		t.Errorf("VerifyCrossReference: %v", res)
	}
}

// A clock whose head timestamps leave the canonical number range fails the example at the head that cannot be signed; a later
// publish must not hide that failure.
func TestP4xBuildMeshExampleReportsAHeadThatCannotBeSigned(t *testing.T) {
	const want = "publishHead: the head is not canonical JSON"
	for name, now := range map[string]float64{"only the first head": -float64(maxSafeInt) + 1500, "every head": -float64(maxSafeInt)} {
		ex, err := BuildMeshExample(now)
		if ex != nil || err == nil || err.Error() != want {
			t.Errorf("%s: %v %v", name, ex != nil, err)
		}
	}
}
