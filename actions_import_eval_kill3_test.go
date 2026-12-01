package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestN8yEvalStatPrecisionBoundError(t *testing.T) {
	if _, err := aevStat("t", []aevRow{{false, true}}, 0); err == nil {
		t.Fatal("a precision bound with an invalid alpha must fail")
	}
}

func n8yEvalRules() map[string]any {
	return map[string]any{"version": "v", "rules": []any{map[string]any{"id": "r1", "match": map[string]any{"path_re": "."}, "adds": []any{"pca.bulk"}}}}
}

func n8yEvalStat(t *testing.T, list any, trait string) map[string]any {
	t.Helper()
	for _, s := range list.([]any) {
		if m := s.(map[string]any); m["trait"] == trait {
			return m
		}
	}
	t.Fatalf("trait %s missing from %v", trait, list)
	return nil
}

func TestN8yEvalSuggestSkipsUnmappedEntry(t *testing.T) {
	e2 := aevkEntry("e2", "openapi", "things", "bulk")
	both, err := ActionEvalSuggest([]any{aevkEntry("e1", "mcp", ""), e2}, n8yEvalRules(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	alone, err := ActionEvalSuggest([]any{e2}, n8yEvalRules(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if both["mapped"] != alone["mapped"] || !reflect.DeepEqual(both["flagged"], alone["flagged"]) || !reflect.DeepEqual(both["suggested"], alone["suggested"]) {
		t.Fatalf("an unmapped entry must not change the scores: %v vs %v", both, alone)
	}
	st := n8yEvalStat(t, both["suggested"], "bulk")
	if st["tp"] != jsNumber(1) || st["predicted"] != jsNumber(1) {
		t.Fatalf("the later entry is still scored: %v", st)
	}
}

func TestN8yEvalSuggestAlphaErrors(t *testing.T) {
	zero := 0.0
	if _, err := ActionEvalSuggest([]any{aevkEntry("e1", "openapi", "things", "bulk")}, nil, nil, &zero); err == nil {
		t.Fatal("an invalid alpha must fail the evaluation")
	}
}

func TestN8yEvalSuggestClosureError(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["x.t"] = TraitDef{ID: "x.t", Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "c", Implies: []string{"x.missing"}}
	rules := map[string]any{"version": "v", "rules": []any{map[string]any{"id": "r1", "match": map[string]any{"path_re": "."}, "adds": []any{"x.t"}}}}
	if _, err := ActionEvalSuggest([]any{aevkEntry("e1", "openapi", "things")}, rules, reg, nil); err == nil {
		t.Fatal("a trait implying an unknown trait must fail the closure")
	}
}

func TestN8yEvalOpenAPIWithoutMethod(t *testing.T) {
	e := map[string]any{"id": "e1", "kind": "openapi", "name": "n", "description": "d", "params": []any{}, "labels": []any{}, "src": "syn", "path": "/n"}
	res, err := ActionEvalImportCorpus([]any{e})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := res["defs"].(map[string]any)["e1"]; !has {
		t.Fatalf("an entry without a method is a GET: %v", res["defs"])
	}
}

func TestN8yEvalOpenAPIBodyWithoutParams(t *testing.T) {
	doc := aevOpenAPIDoc([]map[string]any{{"kind": "openapi", "name": "n", "path": "/n", "method": "post", "params": []any{}}})
	op := doc["paths"].(map[string]any)["/n"].(map[string]any)["post"].(map[string]any)
	if _, has := op["requestBody"]; has {
		t.Fatalf("no params, no request body: %v", op)
	}
}

func TestN8yEvalGraphQLSectionsOnlyWhenUsed(t *testing.T) {
	m := aevGraphQLSDL([]map[string]any{{"name": "do_it", "description": "d", "params": []any{}}})
	if m != "type Mutation {\n  \"d\"\n  do_it: String\n}\n" {
		t.Fatalf("mutation only: %q", m)
	}
	q := aevGraphQLSDL([]map[string]any{{"name": "get", "description": "d", "params": []any{}}})
	if q != "type Query {\n  \"d\"\n  get: String\n}\n" {
		t.Fatalf("query only: %q", q)
	}
}

func TestN8yEvalDefKeyFallbacks(t *testing.T) {
	if got := aevDefKey(map[string]any{"bindings": map[string]any{}}); got != "" {
		t.Fatalf("no binding: %q", got)
	}
	d := map[string]any{"bindings": map[string]any{"graphql": map[string]any{"field": nil}, "asyncapi": map[string]any{"channel": "ch"}}}
	if got := aevDefKey(d); got != "ch" {
		t.Fatalf("a null graphql field falls through: %q", got)
	}
}

func TestN8yEvalImportCorpusErrorTodoZero(t *testing.T) {
	defs, todo, err := aevImportCorpus([]map[string]any{aevkEntry("e1", "graphql", "%")})
	if err == nil || todo != 0 || defs != nil {
		t.Fatalf("got %v %d %v", defs, todo, err)
	}
}

func TestN8yEvalSpecGroupsStayApart(t *testing.T) {
	e1 := aevkEntry("e1", "mcp", "t")
	e2 := aevkEntry("e2", "mcp", "t")
	e2["spec"] = "undefined"
	one, err := ActionEvalImportCorpus([]any{e1})
	if err != nil {
		t.Fatal(err)
	}
	two, err := ActionEvalImportCorpus([]any{e1, e2})
	if err != nil {
		t.Fatal(err)
	}
	if len(two["defs"].(map[string]any)) != 2 {
		t.Fatalf("both entries import: %v", two)
	}
	if jsF(two["todo"]) != 2*jsF(one["todo"]) {
		t.Fatalf("an entry without a spec is not grouped with spec 'undefined': %v vs %v", two["todo"], one["todo"])
	}
}

func TestN8yEvalMarkdownSourceOrderUTF16(t *testing.T) {
	src := func() map[string]any { return map[string]any{"entries": jsNumber(1), "flagged": []any{}} }
	r := map[string]any{"rules_version": "v", "entries": jsNumber(1), "mapped": jsNumber(1), "alpha": jsNumber(0.05), "flagged": []any{}, "suggested": []any{},
		"by_source": map[string]any{"Ａ": src(), "\U00010000": src()}}
	md := ActionEvalRenderMarkdown(r)
	a, b := strings.Index(md, "## Source: \U00010000"), strings.Index(md, "## Source: Ａ")
	if a < 0 || b < 0 || a > b {
		t.Fatalf("sources sort by UTF-16 code unit: %d %d", a, b)
	}
}

func TestN8yEvalRealFloorBoundary(t *testing.T) {
	r := map[string]any{"entries": jsNumber(5), "mapped": jsNumber(5), "by_source": map[string]any{
		"real/holdout": map[string]any{"entries": jsNumber(5), "flagged": []any{map[string]any{"trait": "t", "positives": jsNumber(2), "recall_lower": jsNumber(0.5)}}},
	}}
	f := ActionEvalFloors{RealMinEntries: 5, Real: []ActionEvalFloor{{Trait: "t", RecallLower: 0.5, MinPositives: 2}}}
	if got := ActionEvalFloorFailures(r, f); len(got) != 0 {
		t.Fatalf("a bound equal to its real floor passes: %v", got)
	}
	f.Real[0].RecallLower = 0.6
	if got := ActionEvalFloorFailures(r, f); len(got) != 1 {
		t.Fatalf("a bound under its real floor fails: %v", got)
	}
}
