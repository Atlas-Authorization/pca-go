package pca

import (
	"bytes"
	"strings"
	"testing"
)

func l4dNLCatalog() *IntentNLCatalog {
	return NewIntentNLCatalog([]CatalogAction{{Connector: "acme", Action: "ping", Verb: "acme.ping", Reversibility: "reversible", BlastRadius: 0.05,
		Description: "Pings acme.", Traits: []string{}}})
}

func TestL4dPolicyFromNLReturnsAGroundingFailure(t *testing.T) {
	// a '$' limit on a verb with no amount field cannot be enforced, so compiling the grounded policy fails
	raw := `{"permissions":{"acme":["ping"]},"limits":{"ping":"$5/day"}}`
	req := PolicyFromNLRequest{Instruction: "ping acme", Complete: nlCompletion(raw), Catalog: l4dNLCatalog()}
	if out, err := PolicyFromNL(req); err == nil || out != nil || !strings.Contains(err.Error(), "no amount field") {
		t.Fatalf("policy: %v %v", out, err)
	}
	if out, err := DraftPolicyFromNL(req); err == nil || out != nil || !strings.Contains(err.Error(), "no amount field") {
		t.Fatalf("draft: %v %v", out, err)
	}
}

func TestL4dLoadRefusesANonStringActionEvenWhenTheEmptyVerbIsKnown(t *testing.T) {
	c := NewIntentNLCatalog([]CatalogAction{
		{Connector: "acme", Action: "ping", Verb: "acme.ping", Reversibility: "reversible"},
		{Connector: "acme", Action: "", Verb: "acme.", Reversibility: "reversible"},
	})
	cd, err := NLCatalogDigest(c)
	if err != nil {
		t.Fatal(err)
	}
	perms, limits := map[string]any{"acme": []any{jsNumber(5), "ping"}}, map[string]any{}
	h, err := NLDraftDigest(perms, limits, cd)
	if err != nil {
		t.Fatal(err)
	}
	draft := map[string]any{"status": "draft", "permissions": perms, "limits": limits, "catalog_digest": cd, "instruction": "x", "digest": h}
	r := LoadApprovedPolicy(draft, map[string]any{}, LoadApprovedOptions{Reviewers: []string{"r"}, Catalog: c})
	if r["ok"] != false || r["reason"] != NLUnknownVerbs {
		t.Fatalf("%v", r)
	}
}

func TestL4dAgentFromApprovedNLWorksOnTheWallClock(t *testing.T) {
	draft, _, kp, cat, _ := l4cApprovedFixture(t)
	approval, err := ApproveNLDraft(draft, l4cSeed(), NLApprovalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := KeyPairFromSeed(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := AgentFromApprovedNL(AgentFromApprovedNLRequest{LoadApprovedOptions: LoadApprovedOptions{Reviewers: []string{kp.Public}, Catalog: cat},
		Draft: draft, Approval: approval, Principal: principal, Goal: "ping acme", Aud: "aud"})
	if err != nil || a == nil || a.Agent == nil {
		t.Fatalf("%v %v", a, err)
	}
}
