package pca

import (
	"encoding/json"
	"testing"
)

// A shape check that panics (here an observation time the safe-integer test accepts but the numeric read refuses) is reported
// as a malformed profile with the panic text, never as a well-formed one.
func TestIntentProfileKillShapePanicIsReported(t *testing.T) {
	signed := ixPfKillSigned(t, ixPfKillBody())
	obs := map[string]any{"verb": "x", "values": map[string]any{}, "y": 0.0, "at": json.Number("5")}
	prior := map[string]any{"observations": []any{obs}, "maps": []any{}}
	got := ixProfileShapeError(ixPfKillWith(signed, "prior", prior), true)
	if got != "malformed profile: not a number" {
		t.Fatalf("got %q", got)
	}
}

func ixPfKillCeilingProfile(where map[string]any) map[string]any {
	rule := map[string]any{"verb": "send", "where": []any{where}}
	return map[string]any{
		"expires_at": 100.0,
		"scope":      map[string]any{},
		"standing":   map[string]any{"deny": []any{rule}, "permit": []any{}},
	}
}

func ixPfKillCeiling(p map[string]any, values map[string]any) bool {
	vs := map[string]any{"verb": "send", "reversibility": "reversible"}
	o := map[string]any{"verb": "send", "values": values}
	return ixProfileCeiling(p, map[string]any{"now": 1.0}, vs, o)
}

// The deny rules see the outcome's environment and subject, and only when the outcome has them.
func TestIntentProfileKillCeilingContext(t *testing.T) {
	env := ixPfKillCeilingProfile(map[string]any{"field": "env.region", "op": "eq", "value": "eu"})
	if ixPfKillCeiling(env, map[string]any{"env.region": "eu"}) {
		t.Fatal("a deny rule on the environment matches the outcome's environment")
	}
	if !ixPfKillCeiling(env, map[string]any{"env.region": "us"}) {
		t.Fatal("a different environment value is not denied")
	}
	sub := ixPfKillCeilingProfile(map[string]any{"field": "subject.tier", "op": "eq", "value": "free"})
	if ixPfKillCeiling(sub, map[string]any{"subject.tier": "free"}) {
		t.Fatal("a deny rule on the subject matches the outcome's subject")
	}
	// No environment or subject on the outcome: the context has no such member at all (not a null one).
	for _, f := range []string{"env", "subject"} {
		absent := ixPfKillCeilingProfile(map[string]any{"field": f, "op": "exists", "value": false})
		if ixPfKillCeiling(absent, map[string]any{}) {
			t.Fatalf("%s is absent from the context, so a rule requiring it absent denies", f)
		}
	}
}
