package pca

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestL4cNLCatalogDigestKeepsTheOrderOfEqualVerbs(t *testing.T) {
	a := CatalogAction{Verb: "x.y", Reversibility: "reversible"}
	b := CatalogAction{Verb: "x.y", Reversibility: "irreversible"}
	d1, err1 := NLCatalogDigest(&IntentNLCatalog{specs: []CatalogAction{a, b}})
	d2, err2 := NLCatalogDigest(&IntentNLCatalog{specs: []CatalogAction{b, a}})
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if d1 == d2 {
		t.Fatal("rows with equal verbs keep their given order, so the digest follows it")
	}
}

func TestL4cSortedListKeepsTheOrderOfEqualKeys(t *testing.T) {
	out, err := nlSortedList([]any{"1", jsNumber(1)})
	if err != nil {
		t.Fatal(err)
	}
	if s, isStr := out[0].(string); !isStr || s != "1" {
		t.Fatalf("a stable sort keeps the string first: %v", out)
	}
}

func TestL4cSortedPermissionsShapes(t *testing.T) {
	if m, err := nlSortedPermissions([]any{}); err != nil || len(m) != 0 {
		t.Fatalf("an empty list is no permissions: %v %v", m, err)
	}
	for _, bad := range []any{[]any{"x"}, "x", nil, jsNumber(1)} {
		if _, err := nlSortedPermissions(bad); err == nil || err.Error() != "permissions must be an object" {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := nlSortedPermissions(map[string]any{"a": jsNumber(5)}); err == nil || err.Error() != "value is not iterable" {
		t.Fatalf("a connector's actions must be iterable: %v", err)
	}
}

func TestL4cDraftDigestsRefuseBadPermissions(t *testing.T) {
	d, err := NLDraftDigestV2("x", map[string]any{}, "cd", map[string]any{})
	if err == nil || d != "" {
		t.Fatalf("v2: %q %v", d, err)
	}
	d, err = NLDraftDigest(map[string]any{"a": jsNumber(5)}, map[string]any{}, "cd")
	if err == nil || d != "" {
		t.Fatalf("v1: %q %v", d, err)
	}
}

func TestL4cLintsRefuseBadLimits(t *testing.T) {
	c := NewIntentNLCatalog(nil)
	perms := map[string]any{"github": []any{"read"}}
	if _, err := nlLints(perms, map[string]any{"github.read": jsNumber(1)}, c); err == nil || err.Error() != "parseLimit: limit must be a string" {
		t.Fatalf("a non-string limit: %v", err)
	}
	for _, lim := range []any{"x", []any{}, jsNumber(1)} {
		if _, err := nlLints(perms, lim, c); err == nil || err.Error() != "limits must be an object" {
			t.Errorf("limits %v: %v", lim, err)
		}
	}
	if l, err := nlLints(map[string]any{}, "x", c); err != nil || len(l) != 0 {
		t.Fatalf("no permissions, no lints: %v %v", l, err)
	}
}

func TestL4cLintErrorsOnlyCountTheErrorLevel(t *testing.T) {
	if !nlLintErrors([]any{map[string]any{"level": "warn"}, "x", map[string]any{"level": "error"}}) {
		t.Fatal("an error-level lint is an error")
	}
	if nlLintErrors([]any{map[string]any{"level": "warn"}, "error", map[string]any{}}) {
		t.Fatal("no error-level lint")
	}
}

func TestL4cCompletionIsRequired(t *testing.T) {
	if _, err := PolicyFromNL(PolicyFromNLRequest{Instruction: "x"}); err == nil || err.Error() != "complete must be a function" {
		t.Fatalf("policy: %v", err)
	}
	if _, err := DraftPolicyFromNL(PolicyFromNLRequest{Instruction: "x"}); err == nil || err.Error() != "complete must be a function" {
		t.Fatalf("draft: %v", err)
	}
}

func l4cApprovableDraft() map[string]any {
	return map[string]any{"analyzerOk": true, "unknownVerbs": []any{}, "digest": "d", "catalog_digest": "c"}
}

func l4cSeed() []byte { return bytes.Repeat([]byte{7}, 32) }

func TestL4cApproveRefusesWhatItShould(t *testing.T) {
	now := 1.7e12
	o := NLApprovalOptions{Now: &now}
	if _, err := ApproveNLDraft(nil, l4cSeed(), o); err == nil || err.Error() != "Cannot read properties of null (reading 'analyzerOk')" {
		t.Fatalf("not an object: %v", err)
	}
	for name, uv := range map[string]any{"list": []any{"x.y"}, "string": "x.y"} {
		d := l4cApprovableDraft()
		d["unknownVerbs"] = uv
		if _, err := ApproveNLDraft(d, l4cSeed(), o); err == nil || err.Error() != "approveDraft: the draft proposed verbs that are not in the catalog" {
			t.Errorf("%s: %v", name, err)
		}
	}
	d := l4cApprovableDraft()
	d["unknownVerbs"] = ""
	if _, err := ApproveNLDraft(d, l4cSeed(), o); err != nil {
		t.Fatalf("an empty string has no unknown verbs: %v", err)
	}
	d = l4cApprovableDraft()
	delete(d, "unknownVerbs")
	if _, err := ApproveNLDraft(d, l4cSeed(), o); err == nil || err.Error() != "Cannot read properties of undefined (reading 'length')" {
		t.Fatalf("missing unknownVerbs: %v", err)
	}
	d = l4cApprovableDraft()
	delete(d, "digest")
	if _, err := ApproveNLDraft(d, l4cSeed(), o); err == nil || err.Error() != "canonicalize: unsupported type undefined" {
		t.Fatalf("missing digest: %v", err)
	}
	if _, err := ApproveNLDraft(l4cApprovableDraft(), []byte("short"), o); err == nil {
		t.Fatal("a seed of the wrong length is refused")
	}
	d = l4cApprovableDraft()
	d["digest"] = struct{}{}
	if _, err := ApproveNLDraft(d, l4cSeed(), o); err == nil {
		t.Fatal("a digest that cannot be canonicalized is refused")
	}
}

func TestL4cApproveUsesTheGivenLifetime(t *testing.T) {
	now, ttl := 1.7e12, 1000.0
	a, err := ApproveNLDraft(l4cApprovableDraft(), l4cSeed(), NLApprovalOptions{Now: &now, TtlMs: &ttl})
	if err != nil {
		t.Fatal(err)
	}
	if a["approved_at"] != jsNumber(now) || a["expires_at"] != jsNumber(now+ttl) {
		t.Fatalf("%v %v", a["approved_at"], a["expires_at"])
	}
}

func TestL4cLegacyApprovalRefusesPermissionsItCannotDigest(t *testing.T) {
	now := 1.7e12
	d := l4cApprovableDraft()
	d["permissions"] = []any{"x"}
	d["limits"] = map[string]any{}
	if _, err := ApproveNLDraftLegacyV1(d, l4cSeed(), NLApprovalOptions{Now: &now}); err == nil || err.Error() != "permissions must be an object" {
		t.Fatalf("%v", err)
	}
}

func TestL4cSafeIntegerCheck(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{{"x", false}, {1.5, false}, {math.Copysign(0, -1), false}, {9007199254740993.0, false}, {jsNumber(1), true}, {0.0, true}} {
		if _, ok := nlIsInt(c.v); ok != c.want {
			t.Errorf("nlIsInt(%v) = %v", c.v, ok)
		}
	}
}

func TestL4cLoadReportsAPanicAsMalformed(t *testing.T) {
	c0 := &IntentNLCatalog{} // no catalog behind it: looking a verb up panics
	cd, err := NLCatalogDigest(c0)
	if err != nil {
		t.Fatal(err)
	}
	perms, limits := map[string]any{"gmail": []any{"draft"}}, map[string]any{}
	h, err := NLDraftDigest(perms, limits, cd)
	if err != nil {
		t.Fatal(err)
	}
	draft := map[string]any{"status": "draft", "permissions": perms, "limits": limits, "catalog_digest": cd, "instruction": "x", "digest": h}
	r := LoadApprovedPolicy(draft, map[string]any{}, LoadApprovedOptions{Reviewers: []string{"r"}, Catalog: c0})
	if r["ok"] != false || r["reason"] != NLMalformedApproval {
		t.Fatalf("%v", r)
	}
}

func TestL4cLoadLegacyDraftMalformedVersusTampered(t *testing.T) {
	c := NewIntentNLCatalog(nil)
	cd, _ := NLCatalogDigest(c)
	opts := LoadApprovedOptions{Reviewers: []string{"r"}, Catalog: c}
	bad := map[string]any{"status": "draft", "permissions": []any{"x"}, "limits": map[string]any{}, "catalog_digest": cd, "instruction": "x", "digest": "d"}
	if r := LoadApprovedPolicy(bad, map[string]any{}, opts); r["reason"] != NLMalformedApproval {
		t.Fatalf("an undigestable draft: %v", r)
	}
	tampered := map[string]any{"status": "draft", "permissions": map[string]any{"github": []any{"read"}}, "limits": map[string]any{}, "catalog_digest": cd, "instruction": "x", "digest": "d"}
	if r := LoadApprovedPolicy(tampered, map[string]any{}, opts); r["reason"] != NLTamperedDraft {
		t.Fatalf("a wrong digest: %v", r)
	}
}

func l4cApprovedFixture(t *testing.T) (map[string]any, map[string]any, *KeyPair, *IntentNLCatalog, float64) {
	t.Helper()
	cat := NewIntentNLCatalog([]CatalogAction{{Connector: "acme", Action: "ping", Verb: "acme.ping", Reversibility: "reversible", BlastRadius: 0.05,
		Description: "Pings acme.", Traits: []string{}}})
	draft, err := DraftPolicyFromNL(PolicyFromNLRequest{Instruction: "ping acme", Complete: nlCompletion(`{"permissions":{"acme":["ping"]}}`), Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	if draft["analyzerOk"] != true {
		t.Fatalf("the fixture draft must pass the analyzer: %v", draft)
	}
	now := 1.7e12
	approval, err := ApproveNLDraft(draft, l4cSeed(), NLApprovalOptions{Now: &now})
	if err != nil {
		t.Fatal(err)
	}
	kp, err := KeyPairFromSeed(l4cSeed())
	if err != nil {
		t.Fatal(err)
	}
	return draft, approval, kp, cat, now
}

func TestL4cAgentFromApprovedUsesTheCatalogAndSurfacesTheMintError(t *testing.T) {
	draft, approval, kp, cat, now := l4cApprovedFixture(t)
	principal, err := KeyPairFromSeed(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	req := AgentFromApprovedNLRequest{LoadApprovedOptions: LoadApprovedOptions{Reviewers: []string{kp.Public}, Catalog: cat, Now: &now},
		Draft: draft, Approval: approval, Principal: principal, Goal: "ping acme", Aud: "aud"}
	a, err := AgentFromApprovedNL(req)
	if err != nil {
		t.Fatalf("the custom catalog's verb must mint: %v", err)
	}
	if a.Agent == nil || a.Reviewer != kp.Public || a.LegacyUnboundInstruction {
		t.Fatalf("%+v", a)
	}
	req.Principal = nil
	if a, err := AgentFromApprovedNL(req); err == nil || a != nil || !strings.Contains(err.Error(), "principal required") {
		t.Fatalf("a mint failure is returned: %v %v", a, err)
	}
}
