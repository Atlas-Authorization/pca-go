package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestL6AugmentOmegaKeepsIntegralCuts(t *testing.T) {
	omega := map[string]any{"approximate": false, "verbs": []any{map[string]any{"verb": "pay", "dims": []any{}}}}
	psi := map[string]any{"monitors": []any{}, "accumulators": []any{map[string]any{"id": "a", "holder": map[string]any{"kind": "site_local"}, "domain_max": 100.0}}}
	opts := map[string]any{"cuts": map[string]any{"a": []any{50.0, 5.0, 5.0, 2.5, 500.0}}}
	out := ixAugmentOmega(omega, psi, opts)
	dims := ixL(ixM(ixL(out["verbs"])[0])["dims"])
	if len(dims) != 1 {
		t.Fatalf("dims %v", dims)
	}
	if got := ixM(dims[0])["cuts"]; !reflect.DeepEqual(got, []any{5.0, 50.0}) {
		t.Fatalf("cuts %#v", got)
	}
}

func TestL6AugmentOmegaSelectedWithoutUnitDoesNotLookUpTheSchema(t *testing.T) {
	omega := map[string]any{"approximate": false, "verbs": []any{map[string]any{"verb": "pay", "dims": []any{}}}}
	psi := map[string]any{"monitors": []any{}, "accumulators": []any{map[string]any{"id": "a", "holder": map[string]any{"kind": "site_local"},
		"sel": map[string]any{"verbs": []any{"other"}}, "domain_max": 100.0}}}
	opts := map[string]any{"scope": "selected", "schema": map[string]any{"verbs": []any{map[string]any{"verb": "pay"}}}}
	out := ixAugmentOmega(omega, psi, opts)
	if dims := ixL(ixM(ixL(out["verbs"])[0])["dims"]); len(dims) != 0 {
		t.Fatalf("dims %v", dims)
	}
}

func TestL6StepTrajectoryRefusesAVerbOutsideTheSpace(t *testing.T) {
	// a verb entry without a "verb" member must not match the nil verb of an absent lift
	omega := map[string]any{"verbs": []any{map[string]any{"dims": []any{}}}}
	called := false
	cand := map[string]any{"id": "e1", "verb": "x", "resource": "r", "params": map[string]any{}, "t": 1.0}
	out := ixStepTrajectory(omega, map[string]any{}, []any{}, cand, func(string, []any) bool { called = true; return true }, nil)
	if out["admitted"] != false || called || out["lifted"] != nil || len(ixL(out["history"])) != 0 {
		t.Fatalf("out %#v called=%v", out, called)
	}
}

func TestL6SanitizeTruncatesAtFiftyEight(t *testing.T) {
	if got := ixSanitize("ab-c d"); got != "ab_c_d" {
		t.Fatalf("got %q", got)
	}
	if got := ixSanitize(strings.Repeat("a", 58)); got != strings.Repeat("a", 58) {
		t.Fatalf("got %q", got)
	}
	if got := ixSanitize(strings.Repeat("a", 70)); got != strings.Repeat("a", 58) {
		t.Fatalf("got %q", got)
	}
}

func TestL6DefaultAccumulatorIdIsCappedAtSixtyFour(t *testing.T) {
	verb := strings.Repeat("v", 58)
	schema := map[string]any{"verbs": []any{map[string]any{"verb": verb, "params": map[string]any{
		"action.params.amount": map[string]any{"type": "integer", "semantic": "money.amount"}}}}}
	out := ixDefaultAccumulators(schema, map[string]any{"spendDomainMax": 100.0})
	if len(out) != 2 {
		t.Fatalf("out %v", out)
	}
	want := ("spend_" + verb + "_amount")[:64]
	if id := ixM(out[0])["id"]; id != want {
		t.Fatalf("id %v want %v", id, want)
	}
}

func TestL6DescribeAccCellIndexOutOfRangeIsAThrow(t *testing.T) {
	d := map[string]any{"kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{}}
	for _, idx := range []int{-1, 1} {
		func() {
			defer func() {
				r := recover()
				th, ok := r.(ixThrow)
				if !ok || th.msg != "describeAccCell: no such cell" {
					t.Fatalf("idx %d recovered %#v", idx, r)
				}
			}()
			ixDescribeAccCell(d, idx, "x", nil)
		}()
	}
}
