package pca

import (
	"strings"
	"testing"
)

func k10xV2Pass(t *testing.T, v map[string]any) {
	t.Helper()
	c := l7zChecks(t, v)
	if _, wire := c["wire"]; wire {
		t.Fatalf("the v2 fixture was refused on the wire: %s", l7zReasons(v))
	}
	for _, name := range []string{"schema", "intent_session", "accumulators"} {
		if c[name] != "pass" {
			t.Errorf("%s: %q (%s)", name, c[name], l7zReasons(v))
		}
	}
}

// With no params in the v2 context they come from the verify context.
func TestK10xSvV2ParamsFallBackToContext(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	ctx := o["intentV2"].(map[string]any)
	delete(ctx, "params")
	k10xV2Pass(t, l7zSV(p, o))
}

// Params the v2 context carries are not replaced by the verify context's.
func TestK10xSvV2OwnParamsWinOverContext(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	o["context"] = map[string]any{"params": map[string]any{"offer_id": "OTHER"}}
	k10xV2Pass(t, l7zSV(p, o))
}

// A null params member with no verify-context params is dropped, not kept as a non-object.
func TestK10xSvV2NullParamsDroppedWhenNoContextParams(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	o["intentV2"].(map[string]any)["params"] = nil
	delete(o, "context")
	if r := l7zReasons(l7zSV(p, o)); strings.Contains(r, "params must be an object") {
		t.Fatalf("null params kept: %s", r)
	}
}

// With no env in the v2 context the verify context's is used (here a non-object, which the context schema refuses).
func TestK10xSvV2EnvFallsBackToContext(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	o["context"].(map[string]any)["env"] = "not an object"
	if r := l7zReasons(l7zSV(p, o)); !strings.Contains(r, "malformed v2 context: env must be an object") {
		t.Fatalf("reasons: %s", r)
	}
}

// Env the v2 context carries is not replaced by the verify context's.
func TestK10xSvV2OwnEnvWinsOverContext(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	o["intentV2"].(map[string]any)["env"] = map[string]any{}
	o["context"].(map[string]any)["env"] = "not an object"
	if r := l7zReasons(l7zSV(p, o)); strings.Contains(r, "malformed v2 context: env must be an object") {
		t.Fatalf("reasons: %s", r)
	}
}

// With no requireAssurance option no assurance check is reported.
func TestK10xSvNoAssuranceCheckWithoutRequirement(t *testing.T) {
	_, p, o := l7zSVBase(t)
	if _, has := l7zChecks(t, l7zSV(p, o))["assurance"]; has {
		t.Fatal("assurance reported without a requirement")
	}
}
