package pca

import "testing"

func TestP2xLintPrulesUnknownRuleIsNotAViolation(t *testing.T) {
	d := l7yDef("a.b", map[string]any{}, nil)
	l7yStrs(t, "unknown", ActionPrulesViolations(d, []string{"no_such_rule"}))
}

func TestP2xLintPrulesPayNeedsIdempotency(t *testing.T) {
	const r = "pay_has_idempotency"
	pay := func(mode string) map[string]any {
		return l7yDef("a.b", map[string]any{}, map[string]any{"effects": []any{"pay"}, "idempotency": map[string]any{"mode": mode}})
	}
	l7yStrs(t, "none", ActionPrulesViolations(pay("none"), []string{r}), r)
	l7yStrs(t, "natural", ActionPrulesViolations(pay("natural"), []string{r}))
	l7yStrs(t, "not a pay", ActionPrulesViolations(l7yDef("a.b", map[string]any{}, map[string]any{"idempotency": map[string]any{"mode": "none"}}), []string{r}))
}

func TestP2xLintReversibilityKeyBounds(t *testing.T) {
	d := l7yDef("a.b", map[string]any{"k": map[string]any{"type": "integer", "min": jsNumber(0), "max": jsNumber(9)}},
		map[string]any{"reversibility": map[string]any{"by": "k", "default": "irreversible",
			"map": map[string]any{"9007199254740991": "reversible", "9007199254740992": "reversible", "": "reversible"}}})
	if got := ActionReversibilityFor(d, map[string]any{"k": jsNumber(9007199254740991)}); got != "reversible" {
		t.Fatalf("the largest safe integer keys as itself: %q", got)
	}
	if got := ActionReversibilityFor(d, map[string]any{"k": jsNumber(9007199254740992)}); got != "irreversible" {
		t.Fatalf("an unsafe integer has no key: %q", got)
	}
	if got := ActionReversibilityFor(d, map[string]any{}); got != "irreversible" {
		t.Fatalf("a missing parameter never reads the empty key: %q", got)
	}
	if got := ActionReversibilityFor(d, map[string]any{"k": []any{}}); got != "irreversible" {
		t.Fatalf("a non-scalar never reads the empty key: %q", got)
	}
}

func TestP2xLintCompensationItemsMustMatch(t *testing.T) {
	arr := func(item string, required bool) map[string]any {
		return map[string]any{"type": "array", "items": item, "max_items": jsNumber(3), "required": required}
	}
	orig := l7yDef("a.b", map[string]any{"b": arr("string", true)}, nil)
	same := l7yDef("a.c", map[string]any{"b": arr("string", true)}, nil)
	if got := ActionCompensationShape(orig, same); got["ok"] != true {
		t.Fatalf("matching items are copied: %v", got)
	}
	other := l7yDef("a.c", map[string]any{"b": arr("integer", true)}, nil)
	if got := ActionCompensationShape(orig, other); got["ok"] != false {
		t.Fatalf("different items are not a copy: %v", got)
	}
}

func TestP2xLintCompensationIdempotencyParamOnlyForKeyParam(t *testing.T) {
	orig := l7yDef("a.b", map[string]any{}, nil)
	comp := l7yDef("a.c", map[string]any{"k": map[string]any{"type": "string", "required": true}},
		map[string]any{"idempotency": map[string]any{"mode": "none", "param": "k"}})
	if got := ActionCompensationShape(orig, comp); got["ok"] != false {
		t.Fatalf("a param named by a non key_param mode is still needed: %v", got)
	}
	comp = l7yDef("a.c", map[string]any{"k": map[string]any{"type": "string", "required": true}},
		map[string]any{"idempotency": map[string]any{"mode": "key_param", "param": "k"}})
	got := ActionCompensationShape(orig, comp)
	if got["ok"] != true || len(got["shape"].(map[string]any)["copied"].([]any)) != 0 {
		t.Fatalf("the idempotency key parameter is skipped: %v", got)
	}
}

func TestP2xLintDeclaredBlastBelowTheFloor(t *testing.T) {
	d := l7yDef("a.b", map[string]any{}, map[string]any{"effects": []any{"pay"}, "idempotency": map[string]any{"mode": "none"},
		"blast": map[string]any{"radius": "bounded"}})
	l7yWant(t, "blast", l7yLint(t, nil, d), "LD-006", "declared blast 300000 is below the floor 700000", true)
}

func TestP2xLintWildcardIDWithScopeOne(t *testing.T) {
	d := l7yDef("a.b", map[string]any{}, nil)
	d["resource"] = map[string]any{"type": "rt", "id": "*", "scope": "one"}
	l7yWant(t, "one", l7yLint(t, nil, d), "LD-008", "resource id '*' with scope one names every resource at once", true)
}

func TestP2xLintTitleImperativeForms(t *testing.T) {
	mk := func(title string) []map[string]any {
		return l7yLint(t, nil, l7yDef("a.b", map[string]any{}, map[string]any{"title": title}))
	}
	for _, title := range []string{"Creating items", "Created items", "Lists", "Lists items", "A thing", "An item", "The thing"} {
		l7yWant(t, title, mk(title), "LW-001", "is not imperative", true)
	}
	l7yWant(t, "Create", mk("Create item"), "LW-001", "is not imperative", false)
}
