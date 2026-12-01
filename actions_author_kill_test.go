package pca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestAuKillSplitArgsAndFirst(t *testing.T) {
	pos, named, order := auSplitArgs("a=1, b=2, a=3, x")
	if len(order) != 2 || order[0] != "a" || order[1] != "b" || named["a"] != "3" || len(pos) != 1 || pos[0] != "x" {
		t.Fatalf("got %v %v %v", pos, named, order)
	}
	if s, ok := auFirst(nil); s != "" || ok {
		t.Fatalf("got %q %v", s, ok)
	}
}

func TestAuKillShorthandArgumentChecks(t *testing.T) {
	for _, n := range []string{"email", "phone", "url", "uuid", "ccy", "country", "secret", "bool", "date", "datetime"} {
		_, err := ActionParseParamShorthand(n + "(x)")
		if err == nil || !strings.Contains(err.Error(), "'"+n+"' takes no arguments") {
			t.Errorf("%s: %v", n, err)
		}
	}
	_, err := ActionParseParamShorthand("int(1..2,3)")
	if err == nil || !strings.Contains(err.Error(), "'int' takes at most 1 positional argument(s)") {
		t.Errorf("int: %v", err)
	}
	for _, n := range []string{"enum", "set"} {
		_, err := ActionParseParamShorthand(n)
		if err == nil || !strings.Contains(err.Error(), n+" needs values: "+n+"(a|b|c)") {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestAuKillDefaultTitle(t *testing.T) {
	if got := ActionDefaultTitle("acme.invoice.send"); got != "Send invoice" {
		t.Fatalf("got %q", got)
	}
	if got := ActionDefaultTitle("acme.send"); got != "Send" {
		t.Fatalf("one segment after the namespace: %q", got)
	}
	if got := ActionDefaultTitle("a.\xffx"); got != "\xffx" {
		t.Fatalf("an invalid first byte stays as it is: %q", got)
	}
}

func auKillNest(n int, leaf any) any {
	v := leaf
	for i := 0; i < n; i++ {
		v = []any{v}
	}
	return v
}

func TestAuKillExpandFullFormJSONProfile(t *testing.T) {
	deep := map[string]any{"kind": actionDefKind, "verb": "a.b", "source": auKillNest(31, json.Number("1"))}
	if _, err := ActionExpand(deep, nil); err != nil {
		t.Fatalf("nesting down to depth 32 is allowed: %v", err)
	}
	bad := map[string]any{"kind": actionDefKind, "verb": "a.b", "source": json.Number("1.5")}
	if _, err := ActionExpand(bad, nil); err == nil || !strings.Contains(err.Error(), "not strict JSON: numbers must be safe integers") {
		t.Fatalf("got %v", err)
	}
}

func TestAuKillProtoKeyDepthLimit(t *testing.T) {
	if !auHasProtoKey(auKillNest(41, nil), 0) || auHasProtoKey(auKillNest(40, nil), 0) {
		t.Fatal("lists nested deeper than 40 are refused, 40 is allowed")
	}
	nestMap := func(n int) any {
		var v any
		for i := 0; i < n; i++ {
			v = map[string]any{"k": v}
		}
		return v
	}
	if !auHasProtoKey(nestMap(41), 0) || auHasProtoKey(nestMap(40), 0) {
		t.Fatal("objects nested deeper than 40 are refused, 40 is allowed")
	}
}

func TestAuKillLoadValueKeepsTheTextOrderOfMembersAroundRules(t *testing.T) {
	em := map[string]any{"verb": "acme.send", "zzz": json.Number("1"), "aaa": json.Number("2"), "rules": []any{}}
	recordKeyOrder(em, []string{"zzz", "aaa", "verb", "rules"})
	res := auLoadOne(em)
	if msg := fmt.Sprint(res["errors"]); !strings.Contains(msg, "unknown member 'zzz'") {
		t.Fatalf("the first unknown member in text order is reported: %s", msg)
	}
}

func auLoadOne(em map[string]any) map[string]any {
	return ActionLoadValue(map[string]any{"ns": "acme", "actions": []any{em}})
}

func TestAuKillLoadTextSizeLimit(t *testing.T) {
	res := ActionLoadText(strings.Repeat("a", 1<<20), "yaml")
	if msg := fmt.Sprint(res["errors"]); strings.Contains(msg, "larger than") {
		t.Fatalf("exactly the limit is accepted: %s", msg)
	}
	res = ActionLoadText(strings.Repeat("a", 1<<20+1), "yaml")
	if msg := fmt.Sprint(res["errors"]); !strings.Contains(msg, "the file is larger than 1048576 bytes") {
		t.Fatalf("one over is refused: %s", msg)
	}
}

func TestAuKillConstructorsReturnParseErrors(t *testing.T) {
	n := 1_000_000_000_000_000
	if p, err := ActionPText(&n, nil); err == nil || p != nil {
		t.Fatalf("text: %v %v", p, err)
	}
	if p, err := ActionPEnum([]string{"a", ""}, nil); err == nil || p != nil {
		t.Fatalf("enum: %v %v", p, err)
	}
	if p, err := ActionPSet([]string{"a", ""}, nil); err == nil || p != nil {
		t.Fatalf("set: %v %v", p, err)
	}
}
