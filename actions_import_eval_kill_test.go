package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func aevkEntry(id, kind, name string, labels ...any) map[string]any {
	e := map[string]any{"id": id, "kind": kind, "name": name, "description": "d", "params": []any{}, "labels": labels, "src": "syn"}
	if kind == "openapi" {
		e["method"], e["path"] = "GET", "/"+name
	}
	return e
}

func TestKillAevHandTSVLongLineError(t *testing.T) {
	_, err := ActionEvalParseHandTSV(strings.Repeat("a", 100))
	if err == nil || err.Error() != "hand corpus line needs 6 columns: "+strings.Repeat("a", 80) {
		t.Fatalf("got %v", err)
	}
}

func TestKillAevSchemaAndParamNames(t *testing.T) {
	if got := aevSchemaOf("abc"); !reflect.DeepEqual(got, map[string]any{"type": "string"}) {
		t.Fatalf("no type word: %v", got)
	}
	for in, want := range map[string]string{":x": "", "abc": "ab", "a:b": "a", "": ""} {
		if got := aevPname(in); got != want {
			t.Fatalf("aevPname(%q) = %q want %q", in, got, want)
		}
	}
	if got := aevTypeWord("abc"); got != "string" {
		t.Fatalf("aevTypeWord: %q", got)
	}
}

func TestKillAevProtoNameWithoutMethod(t *testing.T) {
	out := aevProtoText([]map[string]any{{"name": "svc", "params": []any{}}})
	if !strings.Contains(out, "rpc undefined(undefinedRequest) returns (Empty);") {
		t.Fatalf("got %q", out)
	}
}

func TestKillAevDefKeyOperationID(t *testing.T) {
	if got := aevDefKey(map[string]any{"bindings": map[string]any{"openapi": map[string]any{"operationId": "op1"}}}); got != "op1" {
		t.Fatalf("got %q", got)
	}
	d := map[string]any{"bindings": map[string]any{"openapi": map[string]any{"operationId": nil}, "mcp": map[string]any{"tool": "t1"}}}
	if got := aevDefKey(d); got != "t1" {
		t.Fatalf("a null operationId falls through: %q", got)
	}
}

func TestKillAevOpenAPIDocKeyWithoutPath(t *testing.T) {
	doc := aevOpenAPIDoc([]map[string]any{{"kind": "openapi", "name": "n", "path": nil, "method": "get"}})
	if _, has := doc["paths"].(map[string]any)["undefined"]; !has {
		t.Fatalf("got %v", doc["paths"])
	}
}

func TestKillAevImportCorpusErrorsAndSkips(t *testing.T) {
	if _, err := ActionEvalImportCorpus([]any{aevkEntry("e1", "graphql", "%")}); err == nil {
		t.Fatal("an unparsable source must fail the import")
	}
	res, err := ActionEvalImportCorpus([]any{aevkEntry("e1", "mcp", ""), aevkEntry("e2", "mcp", "ok")})
	if err != nil {
		t.Fatal(err)
	}
	defs := res["defs"].(map[string]any)
	if _, has := defs["e1"]; has || len(defs) != 1 {
		t.Fatalf("an entry whose def was not emitted is absent: %v", defs)
	}
	if _, has := defs["e2"]; !has {
		t.Fatalf("e2 missing: %v", defs)
	}
}

func TestKillAevRealSplitSurrogatePairs(t *testing.T) {
	if got := ActionEvalRealSplit("\U00010000"); got != "tune" {
		t.Fatalf("a surrogate pair hashes as its first unit: %q", got)
	}
	if got := ActionEvalRealSplit("\xed\xa0\x80"); got != "tune" && got != "holdout" {
		t.Fatalf("a trailing lone high surrogate: %q", got)
	}
}

func TestKillAevStatAlphaError(t *testing.T) {
	if _, err := aevStat("t", []aevRow{{true, true}}, 0); err == nil {
		t.Fatal("an invalid alpha must fail the recall bound")
	}
}

func TestKillAevPctInfinite(t *testing.T) {
	if got, want := aevPct(math.Inf(1)), jsNumberString(math.Inf(1))+"%"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestKillAevSuggestOptionsAndErrors(t *testing.T) {
	rules := map[string]any{}
	for k, v := range ActionDefaultRules() {
		rules[k] = v
	}
	rules["version"] = "custom-1"
	rep, err := ActionEvalSuggest([]any{aevkEntry("e1", "openapi", "things")}, rules, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep["rules_version"] != "custom-1" {
		t.Fatalf("the given rules are used: %v", rep["rules_version"])
	}
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["x.t"] = TraitDef{ID: "x.t", Floor: Profile{Risk: 1, Rev: "reversible"}, Card: "c"}
	rep, err = ActionEvalSuggest([]any{aevkEntry("e1", "openapi", "things", "x.t")}, nil, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range rep["flagged"].([]any) {
		if s.(map[string]any)["trait"] == "x.t" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the given registry's traits are scored: %v", rep["flagged"])
	}
	if _, err := ActionEvalSuggest([]any{aevkEntry("e1", "graphql", "%")}, nil, nil, nil); err == nil {
		t.Fatal("an import failure must fail the evaluation")
	}
	bad := map[string]any{"version": "v", "rules": []any{map[string]any{"match": map[string]any{"path_re": "("}, "traits": []any{"pca.bulk"}}}}
	_, want := jsrCompile("(")
	if want == nil {
		t.Fatal("test premise: an unbalanced group does not compile")
	}
	if _, err := ActionEvalSuggest([]any{aevkEntry("e1", "openapi", "things")}, bad, nil, nil); err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

func TestKillAevFloorFailuresBoundary(t *testing.T) {
	r := map[string]any{"entries": jsNumber(5), "mapped": jsNumber(5), "by_source": map[string]any{
		"real/holdout": map[string]any{"entries": jsNumber(5), "flagged": []any{}},
		"syn":          map[string]any{"entries": jsNumber(5), "flagged": []any{map[string]any{"trait": "t", "recall_lower": jsNumber(0.5)}}},
	}}
	f := ActionEvalFloors{RealMinEntries: 5, Regression: []ActionEvalFloor{{Trait: "t", RecallLower: 0.5}}}
	if got := ActionEvalFloorFailures(r, f); len(got) != 0 {
		t.Fatalf("a bound equal to its floor passes: %v", got)
	}
	f.Regression[0].RecallLower = 0.6
	if got := ActionEvalFloorFailures(r, f); len(got) != 1 {
		t.Fatalf("a bound under its floor fails: %v", got)
	}
}
