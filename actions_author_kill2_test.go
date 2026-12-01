package pca

import (
	"strings"
	"testing"
)

func TestN4yAuSplitArgsLeadingEqualsIsPositional(t *testing.T) {
	pos, named, order := auSplitArgs("=5")
	if len(pos) != 1 || pos[0] != "=5" || len(named) != 0 || len(order) != 0 {
		t.Fatalf("got %v %v %v", pos, named, order)
	}
}

func TestN4yAuIntArgErrorReturnsZero(t *testing.T) {
	n, has, err := auIntArg("x", true, "w")
	if n != 0 || has || err == nil {
		t.Fatalf("got %d %v %v", n, has, err)
	}
}

func TestN4yAuArrayTakesOnePositionalArgument(t *testing.T) {
	_, err := ActionParseParamShorthand("array(string,integer)")
	if err == nil || !strings.Contains(err.Error(), "'array' takes at most 1 positional argument(s)") {
		t.Fatalf("got %v", err)
	}
}

// A shorthand without effects has no strict JSON form (the reference leaves the member undefined), so it is refused; the
// effects member exists exactly when the entry gives one.
func TestN4yAuExpandWithoutEffectsHasNoEffectsMember(t *testing.T) {
	res := map[string]any{"type": "rt", "id": "*", "scope": "one"}
	_, err := ActionExpand(map[string]any{"verb": "a.b", "resource": res}, nil)
	if err == nil || !strings.Contains(err.Error(), "not strict JSON: only JSON values are allowed") {
		t.Fatalf("no effects: %v", err)
	}
	x, err := ActionExpand(map[string]any{"verb": "a.b", "resource": res, "effects": []any{"read"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, has := x.Def["effects"]; !has || len(v.([]any)) != 1 {
		t.Fatalf("effects = %v %v", v, has)
	}
}

func TestN4yAuLoadValueNestingBoundary(t *testing.T) {
	nest := func(n int) any {
		var v any
		for i := 0; i < n; i++ {
			v = map[string]any{"k": v}
		}
		return v
	}
	const msg = "the document contains a '__proto__' member or nests deeper than 40"
	first := func(doc any) string {
		errs, _ := ActionLoadValue(doc)["errors"].([]any)
		if len(errs) == 0 {
			return ""
		}
		m, _ := errs[0].(map[string]any)
		s, _ := m["message"].(string)
		return s
	}
	if first(nest(41)) != msg {
		t.Fatal("a document nested 41 deep must be refused")
	}
	if first(nest(40)) == msg {
		t.Fatal("a document nested 40 deep is within the limit")
	}
}

func TestN4yAuParamConstructorsReturnParseErrors(t *testing.T) {
	lo, hi := 1_000_000_000_000_000, 1_000_000_000_000_001
	if p, err := ActionPInt(&lo, &hi, nil); err == nil || p != nil {
		t.Fatalf("int: %v %v", p, err)
	}
	if p, err := ActionPID("Bad Type", nil); err == nil || p != nil {
		t.Fatalf("id: %v %v", p, err)
	}
}
