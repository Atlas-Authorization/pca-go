package pca

import (
	"errors"
	"math"
	"testing"
)

func n5xCoded(t *testing.T, err error, code string) *CodedError {
	t.Helper()
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want code %s, got %v", code, err)
	}
	return ce
}

func TestN5xRenderApprovalNeedsParams(t *testing.T) {
	r, err := ActionRenderApproval(adkDef(map[string]any{}, nil), nil, nil)
	ce := n5xCoded(t, err, "render_bad_params")
	if r != nil || ce.Msg != "params must be an object" {
		t.Fatalf("%v %q", r, ce.Msg)
	}
}

func TestN5xRenderApprovalRefusesAnEmptyCurrency(t *testing.T) {
	def := adkDef(map[string]any{
		"amt": map[string]any{"type": "integer", "unit": map[string]any{"kind": "money", "ccy": map[string]any{"from": "c"}}},
		"c":   map[string]any{"type": "string"},
	}, nil)
	for _, c := range []any{"", jsNumber(5)} {
		r, err := ActionRenderApproval(def, map[string]any{"amt": jsNumber(5), "c": c}, nil)
		ce := n5xCoded(t, err, "render_unresolved_currency")
		if r != nil || ce.Msg != "the currency of 'amt' is not a string" {
			t.Fatalf("%v: %v %q", c, r, ce.Msg)
		}
	}
	if _, err := ActionRenderApproval(def, map[string]any{"amt": jsNumber(5), "c": "usd"}, nil); err != nil {
		t.Fatalf("a named currency renders: %v", err)
	}
}

func TestN5xRenderDigestForActionRefusals(t *testing.T) {
	def := adkDef(map[string]any{"p": map[string]any{"type": "integer"}}, nil)
	pc := map[string]any{"action": map[string]any{"verb": "other.verb"}}
	d, err := ActionRenderDigestForAction(def, map[string]any{"p": jsNumber(1)}, pc, nil)
	ce := n5xCoded(t, err, "render_verb_mismatch")
	if d != "" || ce.Msg != "the PCActn is for 'other.verb', the definition for 'v.x'" {
		t.Fatalf("%q %q", d, ce.Msg)
	}
	pc = map[string]any{"action": map[string]any{"verb": "v.x", "params_digest": "x"}}
	d, err = ActionRenderDigestForAction(def, map[string]any{"p": math.NaN()}, pc, nil)
	var ce2 *CodedError
	if err == nil || d != "" || (errors.As(err, &ce2) && ce2.Code == "render_params_mismatch") {
		t.Fatalf("an unhashable param is refused as such: %q %v", d, err)
	}
}

// The first definition of a verb keeps it: a later definition's alias never takes it over.
func TestN5xRenderersKeepTheFirstVerbOwner(t *testing.T) {
	first := adkDef(map[string]any{"p": map[string]any{"type": "integer"}}, map[string]any{"verb": "a.x"})
	second := adkDef(map[string]any{"q": map[string]any{"type": "integer"}}, map[string]any{"verb": "b.y", "aliases": []any{"a.x"}})
	render := ActionRenderersFromDefs([]any{first, second}, nil)
	if _, err := render("a.x", map[string]any{"p": jsNumber(1)}); err != nil {
		t.Fatalf("a.x renders with the first definition: %v", err)
	}
	if _, err := render("b.y", map[string]any{"q": jsNumber(1)}); err != nil {
		t.Fatalf("b.y renders with its own definition: %v", err)
	}
}
