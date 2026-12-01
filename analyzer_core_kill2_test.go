package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// Infinite and NaN thresholds never become cell representatives.
func TestN7zCoreNumericCellRepsSkipNonFinite(t *testing.T) {
	got := anlNumericCellReps([]float64{math.Inf(-1), math.Inf(1), math.NaN(), 1, 3})
	if want := []float64{0, 1, 2, 3, 4}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := anlNumericCellReps([]float64{math.Inf(-1)}); got != nil {
		t.Fatalf("only non-finite thresholds: %v", got)
	}
}

func TestN7zCoreValueKeyOfUndefined(t *testing.T) {
	if got := anlValueKey(anlUndef); got != "undefined:undefined" {
		t.Fatalf("%q", got)
	}
}

// A junk or cross-field condition is skipped; the conditions after it still count.
func TestN7zCoreNumericConjunctionSkipsJunkAndRefs(t *testing.T) {
	gt := map[string]any{"field": "x", "op": "gt", "value": 5.0}
	lt := map[string]any{"field": "x", "op": "lt", "value": 3.0}
	ref := map[string]any{"field": "x", "op": "gt", "ref": "y"}
	if anlNumericConjunctionSatisfiable([]any{"junk", gt, lt}) {
		t.Error("junk first: x > 5 and x < 3 is empty")
	}
	if anlNumericConjunctionSatisfiable([]any{ref, gt, lt}) {
		t.Error("ref first: x > 5 and x < 3 is empty")
	}
}

// A map that is neither a group nor a field condition adds no reason.
func TestN7zCoreConditionUndecidableIgnoresNonLeaves(t *testing.T) {
	reasons := &anlSet{}
	anlConditionUndecidable(map[string]any{"op": "like", "value": "x%"}, reasons)
	anlConditionUndecidable(map[string]any{"ref": "y"}, reasons)
	if got := reasons.list(); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

// A junk predicate does not stop the later predicates from being read.
func TestN7zCoreDetectUndecidableContinuesPastJunk(t *testing.T) {
	got := anlDetectUndecidable([]any{"junk", map[string]any{"verb": "a", "resource": "re:x"}})
	if len(got) != 1 || got[0] != "re: regex resource matcher — resource dimension cannot be soundly enumerated" {
		t.Fatalf("%v", got)
	}
}

func TestN7zCoreContextOfActionOmitsAbsentMembers(t *testing.T) {
	act := anlContextOfAction(map[string]any{"params": map[string]any{}})["action"].(map[string]any)
	for _, k := range []string{"verb", "resource", "reversibility_class"} {
		if _, has := act[k]; has {
			t.Errorf("%s must be absent: %v", k, act)
		}
	}
}

func TestN7zCoreBuildRootsOmitsAnUndefinedVerb(t *testing.T) {
	roots := anlBuildRoots(&anlRep{verb: anlUndef, resource: "r", asg: &anlAsg{m: map[string]any{}}})
	if _, has := roots["action"].(map[string]any)["verb"]; has {
		t.Fatalf("%v", roots["action"])
	}
}

func TestN7zCoreScopeAndRegexScopeRefuseNonStrings(t *testing.T) {
	if msg := l12Thrown(t, func() { anlScopeMatches(5.0, "r") }); msg != "scope.startsWith is not a function" {
		t.Errorf("scope: %q", msg)
	}
	if msg := l12Thrown(t, func() { anlScopeStartsRe(5.0) }); msg != "s.startsWith is not a function" {
		t.Errorf("re scope: %q", msg)
	}
}

// A regex scope is read up to 200 source characters and 512 resource characters, and no further.
func TestN7zCoreRegexScopeLimits(t *testing.T) {
	src200, src201 := strings.Repeat("a", 200), strings.Repeat("a", 201)
	if !anlScopeMatches("re:"+src200, src200) {
		t.Error("a 200-character source is read")
	}
	if anlScopeMatches("re:"+src201, src201) {
		t.Error("a 201-character source is refused")
	}
	res := strings.Repeat("a", maxREResourceLen)
	if !anlScopeMatches("re:a*", res) {
		t.Error("a resource of the maximum length is read")
	}
	if anlScopeMatches("re:a*", res+"a") {
		t.Error("a longer resource is refused")
	}
}

// Without maxAmount no amount is checked at all, not even the lower bound.
func TestN7zCoreIntentWithoutMaxAmountChecksNoAmount(t *testing.T) {
	act := map[string]any{"verb": "v", "resource": "r", "params": map[string]any{"amount": -5.0}}
	if k := anlIntentViolationKinds(act, map[string]any{"verbs": []any{"*"}}, "amount", 0.0); len(k) != 0 {
		t.Fatalf("%v", k)
	}
}
