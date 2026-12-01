package pca

import (
	"math"
	"testing"
)

func TestN4xApproveTimeAndTtlBounds(t *testing.T) {
	now := 1.7e12
	try := func(now, ttl float64) error {
		_, err := ApproveNLDraft(l4cApprovableDraft(), l4cSeed(), NLApprovalOptions{Now: &now, TtlMs: &ttl})
		return err
	}
	for name, c := range map[string][2]float64{
		"zero ttl": {now, 0}, "negative ttl": {now, -1}, "ttl past a day": {now, MaxNLApprovalTTLMs + 1},
		"nan ttl": {now, math.NaN()}, "inf ttl": {now, math.Inf(1)}, "nan now": {math.NaN(), 1000}, "inf now": {math.Inf(1), 1000},
	} {
		if err := try(c[0], c[1]); err == nil || err.Error() != "approveDraft: invalid time or ttl" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, ttl := range map[string]float64{"one ms": 1, "a full day": MaxNLApprovalTTLMs} {
		if err := try(now, ttl); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A binding-less draft whose permissions cannot be digested is malformed even when its digest text is empty.
func TestN4xLoadLegacyDraftEmptyDigestUndigestable(t *testing.T) {
	c := NewIntentNLCatalog(nil)
	cd, _ := NLCatalogDigest(c)
	opts := LoadApprovedOptions{Reviewers: []string{"r"}, Catalog: c}
	bad := map[string]any{"status": "draft", "permissions": []any{"x"}, "limits": map[string]any{}, "catalog_digest": cd, "instruction": "x", "digest": ""}
	if r := LoadApprovedPolicy(bad, map[string]any{}, opts); r["reason"] != NLMalformedApproval {
		t.Fatalf("got %v", r)
	}
}

// A limit that matches no granted action is an analyzer error: the load refuses it even with a valid approval.
func TestN4xLoadRefusesAnalyzerErrors(t *testing.T) {
	draft, _, kp, cat, now := l4cApprovedFixture(t)
	nd := map[string]any{}
	for k, v := range draft {
		nd[k] = v
	}
	nd["limits"] = map[string]any{"zzz": "$5/day"}
	h, err := NLDraftDigestV2(nd["permissions"], nd["limits"], nd["catalog_digest"], nd["binding"])
	if err != nil {
		t.Fatal(err)
	}
	nd["digest"] = h
	approval, err := ApproveNLDraft(nd, l4cSeed(), NLApprovalOptions{Now: &now})
	if err != nil {
		t.Fatal(err)
	}
	r := LoadApprovedPolicy(nd, approval, LoadApprovedOptions{Reviewers: []string{kp.Public}, Catalog: cat, Now: &now})
	if r["ok"] != false || r["reason"] != NLAnalyzerError {
		t.Fatalf("got %v", r)
	}
	// the untouched draft loads
	ok := LoadApprovedPolicy(draft, n4xMustApprove(t, draft, now), LoadApprovedOptions{Reviewers: []string{kp.Public}, Catalog: cat, Now: &now})
	if ok["ok"] != true {
		t.Fatalf("control: %v", ok)
	}
}

func n4xMustApprove(t *testing.T, draft map[string]any, now float64) map[string]any {
	t.Helper()
	a, err := ApproveNLDraft(draft, l4cSeed(), NLApprovalOptions{Now: &now})
	if err != nil {
		t.Fatal(err)
	}
	return a
}
