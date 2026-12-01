package pca

import (
	"testing"
)

func TestK13xReversibilityZeroAndNegativeKeys(t *testing.T) {
	mk := func(key string) map[string]any {
		return l7yDef("a.b", map[string]any{"k": map[string]any{"type": "integer", "min": jsNumber(-9), "max": jsNumber(9)}},
			map[string]any{"reversibility": map[string]any{"by": "k", "map": map[string]any{key: "reversible"}, "default": "irreversible"}})
	}
	if got := ActionReversibilityFor(mk("0"), map[string]any{"k": jsNumber(0)}); got != "reversible" {
		t.Fatalf("positive zero keys as 0: %q", got)
	}
	if got := ActionReversibilityFor(mk("-3"), map[string]any{"k": jsNumber(-3)}); got != "reversible" {
		t.Fatalf("a negative integer keys as itself: %q", got)
	}
}

func TestK13xPersonalDataSideEffectKinds(t *testing.T) {
	se := func(kind string) map[string]any {
		return l7yDef("a.run", l7yPII(1), map[string]any{"side_effects": []any{map[string]any{"target": "t", "kind": kind}}})
	}
	l7yWant(t, "export kind", l7yLint(t, nil, se("export")), "LD-005", "personal data can be exported (p0)", true)
	l7yWant(t, "other kind", l7yLint(t, nil, se("notify")), "LD-005", "personal data", false)
}

func TestK13xTitleImperative(t *testing.T) {
	mk := func(title string) map[string]any {
		return l7yDef("a.b", map[string]any{}, map[string]any{"title": title})
	}
	const msg = "is not imperative"
	l7yWant(t, "plural", l7yLint(t, nil, mk("Lists items")), "LW-001", msg, true)
	l7yWant(t, "us ending", l7yLint(t, nil, mk("Status page")), "LW-001", msg, false)
	l7yWant(t, "is ending", l7yLint(t, nil, mk("Analysis page")), "LW-001", msg, false)
}
