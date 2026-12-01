package pca

import (
	"math"
	"testing"
)

func TestP3xRenderApproverCheckRefusesAnotherRender(t *testing.T) {
	def := adkDef(map[string]any{"p": map[string]any{"type": "integer"}}, nil)
	params := map[string]any{"p": jsNumber(1)}
	d, err := ActionApproverRenderCheck(def, params, "not-the-digest", nil)
	ce := n5xCoded(t, err, "render_mismatch")
	if d != "" || ce.Msg != "the approval request commits to a render this definition and these params do not produce" {
		t.Fatalf("%q %q", d, ce.Msg)
	}
	r, err := ActionRenderApproval(def, params, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ApprovalRenderDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ActionApproverRenderCheck(def, params, want, nil); err != nil || got != want {
		t.Fatalf("the matching digest passes: %q %v", got, err)
	}
}

func TestP3xRenderDigestForActionParamsMismatch(t *testing.T) {
	def := adkDef(map[string]any{"p": map[string]any{"type": "integer"}}, nil)
	pc := map[string]any{"action": map[string]any{"verb": "v.x", "params_digest": "x"}}
	d, err := ActionRenderDigestForAction(def, map[string]any{"p": jsNumber(1)}, pc, nil)
	ce := n5xCoded(t, err, "render_params_mismatch")
	if d != "" || ce.Msg != "the supplied params are not the params the PCActn signed" {
		t.Fatalf("%q %q", d, ce.Msg)
	}
}

func TestP3xRenderMoneyExpOnlyWhenDeclared(t *testing.T) {
	for _, withExp := range []bool{false, true} {
		unit := map[string]any{"kind": "money", "ccy": "usd"}
		if withExp {
			unit["exp"] = jsNumber(2)
		}
		def := adkDef(map[string]any{"p": map[string]any{"type": "integer", "unit": unit}}, nil)
		r, err := ActionRenderApproval(def, map[string]any{"p": jsNumber(5)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		fields := r["fields"].([]any)
		u := fields[0].(map[string]any)["unit"].(map[string]any)
		e, has := u["exp"]
		if has != withExp || (withExp && e != jsNumber(2)) || u["ccy"] != "usd" || u["kind"] != "money" {
			t.Fatalf("withExp=%v: unit %v", withExp, u)
		}
	}
}

func TestP3xRenderApprovalSurfacesDefDigestError(t *testing.T) {
	def := adkDef(map[string]any{}, map[string]any{"description": math.NaN()})
	r, err := ActionRenderApproval(def, map[string]any{}, nil)
	if err == nil || r != nil {
		t.Fatalf("an unhashable def must not render: %v %v", r, err)
	}
}
