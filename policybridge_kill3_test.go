package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func kwpb3Skipped(res map[string]any) string {
	var sb strings.Builder
	for _, s := range kwpbSkippedList(res) {
		sb.WriteString(s.(string))
		sb.WriteString("\n")
	}
	return sb.String()
}

func kwpbSkippedList(res map[string]any) []any {
	l, _ := res["report"].(map[string]any)["skipped"].([]any)
	return l
}

func TestPolicyBridgeKill3RegoNot(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow {\n  not input.user == \"bob\"\n}\n")
	p := res["predicates"].([]any)
	if len(p) != 1 {
		t.Fatalf("a negated equality is modelled: %v", res)
	}
	want := []any{map[string]any{"not": map[string]any{"all_of": []any{
		map[string]any{"field": "env.user", "op": "exists"},
		map[string]any{"field": "env.user", "op": "eq", "value": "bob"},
	}}}}
	if got := p[0].(map[string]any)["where"]; !reflect.DeepEqual(got, any(want)) {
		t.Fatalf("not eq is guarded by the field existing: %#v", got)
	}
}

func TestPolicyBridgeKill3RegoUnmodeledMarkerInsideString(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow {\n  input.name == \"a:=b\"\n}\n")
	if len(res["predicates"].([]any)) != 0 || !strings.Contains(kwpb3Skipped(res), `unmodeled statement "input.name == "a:=b""`) {
		t.Fatalf("a statement carrying := is dropped even inside a string: %v", res)
	}
}

func TestPolicyBridgeKill3RegoHalfBracedSet(t *testing.T) {
	res := RegoToPca("package p\ndefault allow = false\nallow { input.x in {1 ; 2 } }\n")
	sk := kwpb3Skipped(res)
	if len(res["predicates"].([]any)) != 0 || !strings.Contains(sk, `unmodeled statement "input.x in {1"`) {
		t.Fatalf("a set needs both braces: %v", res)
	}
}

func kwpb3Model(rels map[string]any) map[string]any {
	return map[string]any{"type_definitions": []any{map[string]any{"type": "doc", "relations": rels}}}
}

func kwpb3Tuple(user, rel, obj string) any {
	return map[string]any{"user": user, "relation": rel, "object": obj}
}

func kwpb3Verbs(res map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, p := range res["predicates"].([]any) {
		out[p.(map[string]any)["verb"].(string)+"|"+p.(map[string]any)["resource"].(string)] = true
	}
	return out
}

func TestPolicyBridgeKill3OpenfgaDirectAndWildcard(t *testing.T) {
	m := kwpb3Model(map[string]any{"viewer": map[string]any{"this": map[string]any{}}})
	res := OpenfgaToPca(m, []any{kwpb3Tuple("user:alice", "viewer", "doc:1")})
	p := res["predicates"].([]any)
	if len(p) != 1 || p[0].(map[string]any)["resource"] != "doc:1" {
		t.Fatalf("a direct tuple grants: %v", res)
	}
	pub := OpenfgaToPca(m, []any{kwpb3Tuple("user:*", "viewer", "doc:1")})
	pp := pub["predicates"].([]any)
	if len(pp) != 1 {
		t.Fatalf("a public tuple grants every subject of the type: %v", pub)
	}
	want := []any{map[string]any{"field": "subject.id", "op": "like", "value": "user:*"}}
	if got := pp[0].(map[string]any)["where"]; !reflect.DeepEqual(got, any(want)) {
		t.Fatalf("public where: %#v", got)
	}
}

func TestPolicyBridgeKill3OpenfgaComputedDepth(t *testing.T) {
	rels := map[string]any{}
	for i := 0; i < 33; i++ {
		rels[fmt.Sprintf("r%d", i)] = map[string]any{"computedUserset": map[string]any{"relation": fmt.Sprintf("r%d", i+1)}}
	}
	rels["r33"] = map[string]any{"this": map[string]any{}}
	res := OpenfgaToPca(kwpb3Model(rels), []any{kwpb3Tuple("user:alice", "r33", "doc:1")})
	v := kwpb3Verbs(res)
	if !v["r1|doc:1"] || !v["r33|doc:1"] {
		t.Fatalf("a chain that ends at depth 32 holds: %v", v)
	}
	if v["r0|doc:1"] {
		t.Fatalf("a chain that ends at depth 33 does not hold: %v", v)
	}
}

func TestPolicyBridgeKill3OpenfgaTtuDepth(t *testing.T) {
	m := kwpb3Model(map[string]any{
		"parent": map[string]any{"this": map[string]any{}},
		"viewer": map[string]any{"union": map[string]any{"child": []any{
			map[string]any{"this": map[string]any{}},
			map[string]any{"tupleToUserset": map[string]any{
				"tupleset":        map[string]any{"relation": "parent"},
				"computedUserset": map[string]any{"relation": "viewer"},
			}},
		}}},
	})
	tuples := []any{kwpb3Tuple("user:alice", "viewer", "doc:o32")}
	for i := 0; i < 32; i++ {
		tuples = append(tuples, kwpb3Tuple(fmt.Sprintf("doc:o%d", i+1), "parent", fmt.Sprintf("doc:o%d", i)))
	}
	res := OpenfgaToPca(m, tuples)
	if !kwpb3Verbs(res)["viewer|doc:o0"] {
		t.Fatalf("32 parent hops still hold: %v", kwpb3Verbs(res))
	}
}

func TestPolicyBridgeKill3OpenfgaUnmodeledUnionChild(t *testing.T) {
	m := kwpb3Model(map[string]any{"viewer": map[string]any{"union": map[string]any{"child": []any{
		map[string]any{"this": map[string]any{}},
		map[string]any{"bogus": map[string]any{}},
	}}}})
	res := OpenfgaToPca(m, []any{kwpb3Tuple("user:alice", "viewer", "doc:1")})
	sk := kwpb3Skipped(res)
	if !strings.Contains(sk, "relation doc#viewer: some union children unsupported and dropped (under-approximated)") {
		t.Fatalf("skipped: %v", sk)
	}
	tr := kwpbReport(t, res, "translated")
	if len(tr) != 1 || tr[0].(string) != "relation doc#viewer (union[direct])" || len(res["predicates"].([]any)) != 1 {
		t.Fatalf("only the modeled child remains: %v", res)
	}
}
