package pca

import (
	"reflect"
	"testing"
)

// actions_import_review.go ActionReviewPriority: a def whose traits do not resolve is an error, not a priority.
func TestN1xReviewPriorityUnknownTrait(t *testing.T) {
	d := l7irDef()
	d["traits"] = []any{"no.such_trait"}
	if p, err := ActionReviewPriority(d, coreRegistry); err == nil || p != 0 {
		t.Fatalf("%d %v", p, err)
	}
	if out, err := ActionReviewQueueOrder([]map[string]any{d}, coreRegistry); err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}

// actions_import_review.go ActionReviewQueueOrder: a suspect-trait def comes before a riskier def without one.
func TestN1xReviewQueuePriorityBeforeRisk(t *testing.T) {
	quiet := l7irDef()
	quiet["verb"] = "a.quiet"
	quiet["traits"] = []any{"pca.unreviewed"} // priority 2, floor risk 3
	suspect := l7irDef()
	suspect["verb"] = "z.pay"
	suspect["effects"] = []any{"delete"} // pca.destructive: priority 0, risk 2
	pq, _ := ActionReviewPriority(quiet, coreRegistry)
	ps, _ := ActionReviewPriority(suspect, coreRegistry)
	eq, _ := adEffective(quiet, coreRegistry, nil)
	es, _ := adEffective(suspect, coreRegistry, nil)
	if pq != 2 || ps != 0 || eq.hintEff.Risk != 3 || es.hintEff.Risk != 2 {
		t.Fatalf("fixture: priorities %d,%d risks %d,%d", pq, ps, eq.hintEff.Risk, es.hintEff.Risk)
	}
	out, err := ActionReviewQueueOrder([]map[string]any{quiet, suspect}, coreRegistry)
	if err != nil || len(out) != 2 || out[0]["verb"] != "z.pay" || out[1]["verb"] != "a.quiet" {
		t.Fatalf("%v %v", out, err)
	}
}

// actions_import_review.go ActionPrepareReview: a declared reversibility below the traits' floor is reported as a clamp.
func TestN1xPrepareReviewRevClamp(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed"}
	d["effects"] = []any{"delete"}
	d["reversibility"] = "reversible"
	hfl, _ := coreRegistry.floorOf(hintTraits(d))
	if hfl.Rev != "rate_limited" {
		t.Fatalf("fixture: floor %s", hfl.Rev)
	}
	out, err := ActionPrepareReview(d, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	clamps, _ := out["effective"].(map[string]any)["clamps"].([]any)
	found := false
	for _, c := range clamps {
		if m, _ := c.(map[string]any); m["field"] == "rev" && m["declared"] == "reversible" && m["floor"] == hfl.Rev {
			found = true
		}
	}
	if !found {
		t.Fatalf("clamps %v", clamps)
	}
}

// actions_import_review.go ActionPrepareReview: a member present on only one side is a change, whichever side.
func TestN1xPrepareReviewChangesCountOneSidedMembers(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed"}
	prev := l7irDef()
	prev["review"] = map[string]any{"state": "unreviewed"}
	prev["description"] = "only before"
	d["notes"] = "only after"
	out, err := ActionPrepareReview(d, coreRegistry, prev)
	if err != nil {
		t.Fatal(err)
	}
	if got := out["changes"]; !reflect.DeepEqual(got, anyStrs([]string{"description", "notes"})) {
		t.Fatalf("changes %v", got)
	}
}

// actions_import_review.go ActionConfirmDef: the confirmed def carries the final traits.
func TestN1xConfirmDefCarriesFinalTraits(t *testing.T) {
	o := l7irOpts(nil)
	o.FinalTraits = []string{"pca.destructive"}
	out := l7irConfirmed(t, l7irSuggested(), o)
	if got := out["traits"]; !reflect.DeepEqual(got, anyStrs([]string{"pca.destructive"})) {
		t.Fatalf("traits %v", got)
	}
}
