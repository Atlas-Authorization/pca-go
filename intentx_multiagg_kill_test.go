package pca

import (
	"strings"
	"testing"
)

func ixMaKillOmega() map[string]any {
	return map[string]any{"verbs": []any{map[string]any{"verb": "v", "weight": 1.0, "reversibility": "reversible", "dims": []any{
		map[string]any{"path": "x", "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "A"}, map[string]any{"kind": "exact", "value": "B"}}}}}}}
}

func ixMaKillObs(x string, y float64) any {
	return map[string]any{"verb": "v", "values": map[string]any{"x": x}, "y": y, "source": "elicitation"}
}

func ixMaKillMap(ref string) map[string]any {
	return ixMaBuild(ixMaKillOmega(), nil, []any{ixMaKillObs("A", 1), ixMaKillObs("B", 1)}, ref)
}

func TestIxMaKillStringifyAndMetric(t *testing.T) {
	if got := ixMaStringify("<&>"); got != `"<&>"` {
		t.Fatalf("html is not escaped: %s", got)
	}
	if _, err := ixTry(func() any { return ixMaStringify(make(chan int)) }); err == nil || !strings.Contains(err.Error(), "pca-intent: not JSON") {
		t.Fatalf("an unencodable tree is refused: %v", err)
	}
	if got := ixMaMetric(map[string]any{}, "uncertainty_ppm"); got != 0 {
		t.Fatalf("a missing metric is 0: %v", got)
	}
}

func TestIxMaKillAggregateRequiresSharedOmega(t *testing.T) {
	a := map[string]any{"omega": map[string]any{"verbs": []any{}}}
	b := map[string]any{"omega": map[string]any{"verbs": []any{map[string]any{"verb": "v"}}}}
	_, err := IntentAggregateMaps([]any{a, b}, map[string]any{"kind": "unanimity"}, nil)
	if err == nil || !strings.Contains(err.Error(), "maps must share") {
		t.Fatalf("got %v", err)
	}
}

func TestIxMaKillAggregateRecordsCaveatFidelityAndOrgs(t *testing.T) {
	res, err := IntentAggregateMaps([]any{ixMaKillMap("a"), ixMaKillMap("b")}, map[string]any{"kind": "unanimity"}, map[string]any{"a": "orgA"})
	if err != nil {
		t.Fatal(err)
	}
	cav := ixL(ixM(res["grant"])["caveats"])
	if len(cav) != 1 || ixM(cav[0])["type"] != "reversibility_max" || ixM(cav[0])["class"] != "reversible" {
		t.Fatalf("the least reversible granted class is recorded even when it is the first: %v", cav)
	}
	if f := ixF(ixM(res["metrics"])["fidelity_est_ppm"]); f != 1000000 {
		t.Fatalf("a principal with no residual risk has fidelity 1: %v", f)
	}
	pp := ixL(ixM(res["aggregation"])["per_principal"])
	if len(pp) != 2 || ixM(pp[0])["org"] != "orgA" || ixM(pp[1])["org"] != nil || ixHas(ixM(pp[1]), "org") {
		t.Fatalf("orgs: %v", pp)
	}
}

func TestIxMaKillRuleOfRefusesPlainMaps(t *testing.T) {
	if r, err := IntentRuleOf(map[string]any{}); err == nil || r != nil {
		t.Fatalf("got %v %v", r, err)
	}
}

func TestIxMaKillLiftRefusals(t *testing.T) {
	_, err := IntentLiftMap(map[string]any{"principals": []any{"a", "b"}}, map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "lift single-principal maps") {
		t.Fatalf("two principals: %v", err)
	}
	m := ixMaKillMap("a")
	m["observations"] = []any{ixMaKillObs("Z", 1)}
	_, err = IntentLiftMap(m, ixMkOmegaFromJSON(ixM(m["omega"])))
	if err == nil || !strings.Contains(err.Error(), "lies outside the map's own") {
		t.Fatalf("outside observation: %v", err)
	}
}

// A dimension the target adds takes the representative of its first cell for the lifted observation.
func TestIxMaKillLiftFillsNewDimensionsWithTheFirstCell(t *testing.T) {
	m := ixMaBuild(ixMaKillOmega(), nil, []any{ixMaKillObs("A", 1)}, "a")
	target := ixMkOmegaFromJSON(ixM(m["omega"]))
	vs := ixM(ixL(target["verbs"])[0])
	vs["dims"] = append(ixL(vs["dims"]), map[string]any{"path": "y", "kind": "cat", "values": []any{
		map[string]any{"kind": "exact", "value": "P"}, map[string]any{"kind": "exact", "value": "Q"}}})
	lifted, err := IntentLiftMap(m, target)
	if err != nil {
		t.Fatal(err)
	}
	obs := ixL(lifted["observations"])
	if len(obs) != 1 || ixM(ixM(obs[0])["values"])["y"] != "P" {
		t.Fatalf("got %v", obs)
	}
}

func TestIxMaKillOrderedKeys(t *testing.T) {
	order := []string{"verbs", "approximate", "verb", "reversibility", "w", "dims", "kind", "path", "lo", "hi", "cuts", "dist", "values", "value"}
	in := map[string]any{}
	parts := []string{}
	val := ixMaStringify("v")
	for _, k := range order {
		in[k] = "v"
		parts = append(parts, ixMaStringify(k)+":"+val)
	}
	want := "{" + strings.Join(parts, ",") + "}"
	// map iteration order is random, so a tie between two ranks would show up as a wrong order in some round
	for i := 0; i < 300; i++ {
		if got := ixMaOrdered(in); got != want {
			t.Fatalf("round %d: %s", i, got)
		}
	}
	mixed := map[string]any{"zzz": "v", "dims": "v", "aaa": "v", "verb": "v"}
	wantMixed := "{" + strings.Join([]string{ixMaStringify("verb") + ":" + val, ixMaStringify("dims") + ":" + val, ixMaStringify("aaa") + ":" + val, ixMaStringify("zzz") + ":" + val}, ",") + "}"
	if got := ixMaOrdered(mixed); got != wantMixed {
		t.Fatalf("ranked keys precede the rest: %s", got)
	}
}
