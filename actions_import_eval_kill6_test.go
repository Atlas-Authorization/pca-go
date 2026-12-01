package pca

import (
	"fmt"
	"reflect"
	"testing"
)

func TestP8xEvalHandTSVFiveColumns(t *testing.T) {
	line := "openapi\tname\tGET /x\t-\t-"
	_, err := ActionEvalParseHandTSV(line)
	if err == nil || err.Error() != "hand corpus line needs 6 columns: "+line {
		t.Fatalf("got %v", err)
	}
	out, err := ActionEvalParseHandTSV(line + "\tdesc")
	if err != nil || len(out) != 1 {
		t.Fatalf("six columns parse: %v %v", out, err)
	}
}

func TestP8xEvalOpenAPIPathParams(t *testing.T) {
	e := map[string]any{"kind": "openapi", "name": "n", "path": "/a/{id}/b/{x}", "method": "get", "params": []any{"id:string", "q:string"}}
	doc := aevOpenAPIDoc([]map[string]any{e})
	op := doc["paths"].(map[string]any)["/a/{id}/b/{x}"].(map[string]any)["get"].(map[string]any)
	ps := op["parameters"].([]any)
	if len(ps) != 3 {
		t.Fatalf("two path parameters and one query parameter: %v", ps)
	}
	want := []map[string]any{
		{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
		{"name": "x", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
		{"name": "q", "in": "query", "schema": map[string]any{"type": "string"}},
	}
	for i, w := range want {
		if !reflect.DeepEqual(ps[i], w) {
			t.Fatalf("parameter %d: %v want %v", i, ps[i], w)
		}
	}
}

func TestP8xEvalMappedDefault(t *testing.T) {
	tbl := map[string]string{"integer": "Int"}
	if got := aevMapped(tbl, "p:weird", "String"); got != "String" {
		t.Fatalf("an unknown type word takes the default: %q", got)
	}
	if got := aevMapped(tbl, "p:integer", "String"); got != "Int" {
		t.Fatalf("a known type word is mapped: %q", got)
	}
}

func p8xSurr(units ...uint16) string {
	b := []byte{}
	for _, u := range units {
		switch {
		case u >= 0xD800 && u <= 0xDFFF:
			b = append(b, 0xED, byte(0x80|(u>>6)&0x3f), byte(0x80|u&0x3f))
		case u < 0x80:
			b = append(b, byte(u))
		default:
			b = append(b, []byte(string(rune(u)))...)
		}
	}
	return string(b)
}

// Each string is chosen so that a change of one bound of the surrogate-pair test flips the split bit (or reads past the end).
func TestP8xEvalRealSplitPairBounds(t *testing.T) {
	cases := []struct {
		s    string
		want string
	}{
		{p8xSurr(0xDBFF, 0xDC00, 0xDBFF), "holdout"},
		{p8xSurr(0xDBFF, 0xE000, 0xDFFF), "tune"},
		{p8xSurr(0xD800, 0xDFFF), "tune"},
		{p8xSurr(0xDC00, 0xDC00), "holdout"},
	}
	for i, c := range cases {
		if got := ActionEvalRealSplit(c.s); got != c.want {
			t.Fatalf("case %d: %q want %q", i, got, c.want)
		}
	}
}

func TestP8xEvalStatPrecisionBoundAt600(t *testing.T) {
	rows := make([]aevRow, 600)
	for i := range rows {
		rows[i] = aevRow{false, true}
	}
	st, err := aevStat("t", rows, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	if st["predicted"] != jsNumber(600) || st["precision_lower"] == nil {
		t.Fatalf("600 predictions still get the exact precision bound: %v", st)
	}
}

func TestP8xEvalSuggestSourcesAndSourceScoreError(t *testing.T) {
	var es []any
	for i := 0; i < 800; i++ {
		e := aevkEntry(fmt.Sprintf("d%d", i), "openapi", fmt.Sprintf("d%d", i))
		e["method"], e["path"] = "DELETE", fmt.Sprintf("/d%d", i)
		if i < 400 {
			e["src"] = "a"
		} else {
			e["src"] = "b"
		}
		es = append(es, e)
	}
	rules := map[string]any{"version": "v", "rules": []any{map[string]any{"id": "r1", "match": map[string]any{"path_re": "^/zzz"}, "adds": []any{"pca.destructive"}}}}
	rep, err := ActionEvalSuggest(es, rules, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bs := rep["by_source"].(map[string]any)
	if len(bs) != 2 {
		t.Fatalf("every source is reported: %v", bs)
	}
	for _, s := range []string{"a", "b"} {
		v, ok := bs[s].(map[string]any)
		if !ok || v["entries"] != jsNumber(400) {
			t.Fatalf("source %s: %v", s, bs[s])
		}
		if st := n8yEvalStat(t, v["flagged"], "destructive"); st["predicted"] != jsNumber(400) {
			t.Fatalf("precondition, source %s flags 400: %v", s, st)
		}
	}
	if st := n8yEvalStat(t, rep["flagged"], "destructive"); st["predicted"] != jsNumber(800) {
		t.Fatalf("precondition, the whole corpus flags 800 (no bound): %v", st)
	}
	zero := 0.0
	if _, err := ActionEvalSuggest(es, rules, nil, &zero); err == nil {
		t.Fatal("an invalid alpha must fail the per-source score, whose precision bound the whole-corpus score skips")
	}
}

func TestP8xEvalFloorFailuresUnimported(t *testing.T) {
	r := map[string]any{"entries": jsNumber(5), "mapped": jsNumber(3), "by_source": map[string]any{
		"real/holdout": map[string]any{"entries": jsNumber(5), "flagged": []any{}},
	}}
	got := ActionEvalFloorFailures(r, ActionEvalFloors{RealMinEntries: 5})
	if !reflect.DeepEqual(got, []string{"2 corpus operations were not imported"}) {
		t.Fatalf("got %v", got)
	}
}
