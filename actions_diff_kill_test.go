package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func adPat(prefix, class string, lo, hi float64) map[string]any {
	return map[string]any{"prefix": prefix, "class": class, "len": []any{jsNumber(lo), jsNumber(hi)}}
}

func TestActionIDMatchesKill(t *testing.T) {
	uuid := strings.Join([]string{"0123abcd", "0123", "0123", "0123", "0123456789ab"}, "-")
	for _, c := range []struct {
		p    any
		id   string
		want bool
	}{
		{"*", "abc", true}, {"*", "", false}, {"*", strings.Repeat("a", 128), true}, {"*", strings.Repeat("a", 129), false}, {"*", "a b", false},
		{"other", "abc", false}, {"other", "", true},
		{map[string]any{"exact": "x"}, "x", true}, {map[string]any{"exact": "x"}, "y", false},
		{adPat("u_", "digits", 1, 3), "u_12", true}, {adPat("u_", "digits", 1, 3), "u_", false}, {adPat("u_", "digits", 1, 3), "u_1", true},
		{adPat("u_", "digits", 1, 3), "u_123", true}, {adPat("u_", "digits", 1, 3), "u_1234", false}, {adPat("u_", "digits", 1, 3), "x_1", false},
		{adPat("u_", "digits", 1, 3), "u_a1", false},
		{map[string]any{"prefix": "p", "class": "digits", "len": []any{jsNumber(1), jsNumber(2), jsNumber(9)}}, "p", true},
		{map[string]any{"prefix": "p", "class": "digits", "len": []any{jsNumber(1)}}, "p", true},
		{adPat("", "uuid", 36, 36), uuid, true}, {adPat("", "uuid", 36, 36), strings.TrimSuffix(uuid, "b")+"-", false},
		{adPat("", "uuid", 36, 36), strings.ToUpper(uuid), false},
	} {
		if got := ActionIDMatches(c.p, c.id); got != c.want {
			t.Fatalf("ActionIDMatches(%v,%q) = %v", c.p, c.id, got)
		}
	}
	if p, c, lo, hi := adIDParts(adPat("a", "hex", 2, 5)); p != "a" || c != "hex" || lo != 2 || hi != 5 {
		t.Fatal("adIDParts")
	}
	if p, c, lo, hi := adIDParts("x"); p != "" || c != "" || lo != 0 || hi != 0 {
		t.Fatal("adIDParts of a non-object")
	}
	if s, ok := adExact(map[string]any{"exact": "q"}); !ok || s != "q" {
		t.Fatal("adExact")
	}
	if _, ok := adExact(map[string]any{}); ok {
		t.Fatal("adExact absent")
	}
	if _, ok := adExact("x"); ok {
		t.Fatal("adExact non-object")
	}
}

func TestActionIDPatternContainsKill(t *testing.T) {
	ex := func(s string) any { return map[string]any{"exact": s} }
	for _, c := range []struct {
		name         string
		outer, inner any
		want         bool
	}{
		{"star outer", "*", adPat("a", "hex", 1, 2), true},
		{"star inner", ex("x"), "*", false},
		{"star inner under pattern", adPat("a", "hex", 1, 4), "*", false},
		{"exact same", ex("x"), ex("x"), true},
		{"exact differ", ex("x"), ex("y"), false},
		{"exact outer, pattern inner", ex("x"), adPat("x", "hex", 0, 0), false},
		{"exact inner inside", adPat("a", "digits", 1, 3), ex("a12"), true},
		{"exact inner outside", adPat("a", "digits", 1, 3), ex("a1234"), false},
		{"nested", adPat("a", "digits", 1, 5), adPat("a1", "digits", 0, 3), true},
		{"hi over", adPat("a", "digits", 1, 5), adPat("a1", "digits", 0, 5), false},
		{"hi exact", adPat("a", "digits", 1, 6), adPat("a1", "digits", 0, 5), true},
		{"lo under", adPat("a", "digits", 3, 9), adPat("a", "digits", 2, 5), false},
		{"lo exact", adPat("a", "digits", 2, 9), adPat("a", "digits", 2, 5), true},
		{"prefix shorter", adPat("ab", "digits", 0, 9), adPat("a", "digits", 0, 5), false},
		{"extension not in class", adPat("a", "digits", 0, 9), adPat("ax", "digits", 0, 3), false},
		{"class subset", adPat("a", "hex", 0, 9), adPat("a", "digits", 0, 3), true},
		{"class not subset", adPat("a", "digits", 0, 9), adPat("a", "hex", 0, 3), false},
		{"uuid in uuid", adPat("", "uuid", 36, 36), adPat("", "uuid", 36, 36), true},
		{"uuid with extension", adPat("", "uuid", 36, 36), adPat("x", "uuid", 36, 36), false},
		{"hex in uuid", adPat("", "uuid", 36, 36), adPat("", "hex", 36, 36), false},
	} {
		if got := ActionIDPatternContains(c.outer, c.inner); got != c.want {
			t.Fatalf("%s: %v", c.name, got)
		}
	}
	if adClassSubset("digits", "hex") != true || adClassSubset("hex", "digits") != false || adClassSubset("slug", "alnum") != false || adClassSubset("digits", "digits") != true {
		t.Fatal("adClassSubset")
	}
}

func TestAdRelations(t *testing.T) {
	for _, c := range []struct {
		o, n []string
		want adRel
	}{
		{[]string{"a"}, []string{"a"}, relEq}, {nil, nil, relEq}, {[]string{"a"}, []string{"a", "b"}, relNarrow}, {[]string{"a", "b"}, []string{"a"}, relWiden},
		{[]string{"a"}, []string{"b"}, relInc}, {[]string{"a", "a"}, []string{"a"}, relEq},
	} {
		if got := adSetRel(c.o, c.n); got != c.want {
			t.Fatalf("adSetRel(%v,%v) = %s", c.o, c.n, got)
		}
	}
	if adRankRel(1, 1) != relEq || adRankRel(1, 2) != relNarrow || adRankRel(2, 1) != relWiden {
		t.Fatal("adRankRel")
	}
	if adProvRank(map[string]any{}) != 2 || adProvRank(map[string]any{"provenance_min": "first_party"}) != 0 || adProvRank(map[string]any{"provenance_min": "tool"}) != 1 ||
		adProvRank(map[string]any{"provenance_min": "agent"}) != 2 || adProvRank(map[string]any{"provenance_min": "x"}) != -1 {
		t.Fatal("adProvRank")
	}
	if adNum(map[string]any{"k": jsNumber(3)}, "k", 9) != 3 || adNum(map[string]any{"k": nil}, "k", 9) != 9 || adNum(map[string]any{}, "k", 9) != 9 || adNum(map[string]any{"k": "s"}, "k", 9) != 9 {
		t.Fatal("adNum")
	}
}

func TestAdSameJSON(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	for _, c := range []struct {
		a, b       any
		aHas, bHas bool
		want       bool
	}{
		{nil, nil, false, false, true}, {nil, nil, true, false, false}, {nil, nil, false, true, false}, {nil, nil, true, true, true},
		{map[string]any{"b": n(1), "a": n(2)}, map[string]any{"a": n(2), "b": n(1)}, true, true, true},
		{[]any{n(1), n(2)}, []any{n(12)}, true, true, false}, {[]any{n(1), n(2)}, []any{n(2), n(1)}, true, true, false},
		{[]any{n(1), n(2)}, []any{n(1), n(2)}, true, true, true},
		{map[string]any{"10": n(1), "2": n(2)}, map[string]any{"2": n(2), "10": n(1)}, true, true, true},
		{map[string]any{"a": anlUndef, "b": n(1)}, map[string]any{"b": n(1)}, true, true, true},
		{map[string]any{"a": map[string]any{"y": n(1), "x": n(2)}}, map[string]any{"a": map[string]any{"x": n(2), "y": n(1)}}, true, true, true},
		{map[string]any{"a": n(1)}, map[string]any{"a": n(2)}, true, true, false}, {map[string]any{"a": n(1)}, map[string]any{"b": n(1)}, true, true, false},
		{"x", "x", true, true, true}, {"x", "y", true, true, false},
	} {
		if got := adSameJSON(c.a, c.aHas, c.b, c.bHas); got != c.want {
			t.Fatalf("adSameJSON(%v,%v) = %v", c.a, c.b, got)
		}
	}
}

func TestAdDomainContains(t *testing.T) {
	n := func(f float64) any { return jsNumber(f) }
	m := func(kv ...any) map[string]any { return rsObj(kv...) }
	for _, c := range []struct {
		name         string
		outer, inner map[string]any
		want         bool
	}{
		{"type differs", m("type", "string"), m("type", "integer"), false},
		{"string plain", m("type", "string"), m("type", "string"), true},
		{"string len equal", m("type", "string", "max_len", n(10)), m("type", "string", "max_len", n(10)), true},
		{"string len over", m("type", "string", "max_len", n(10)), m("type", "string", "max_len", n(11)), false},
		{"string len default over", m("type", "string"), m("type", "string", "max_len", n(1025)), false},
		{"string len default equal", m("type", "string"), m("type", "string", "max_len", n(1024)), true},
		{"object_ref like string", m("type", "object_ref", "max_len", n(5)), m("type", "object_ref", "max_len", n(6)), false},
		{"values nil outer", m("type", "string", "values", nil), m("type", "string"), true},
		{"values outer only", m("type", "string", "values", []any{"a"}), m("type", "string"), false},
		{"values inner nil", m("type", "string", "values", []any{"a"}), m("type", "string", "values", nil), false},
		{"values subset", m("type", "string", "values", []any{"a", "b"}), m("type", "string", "values", []any{"b"}), true},
		{"values not subset", m("type", "string", "values", []any{"a"}), m("type", "string", "values", []any{"a", "b"}), false},
		{"format absent outer", m("type", "string"), m("type", "string", "format", "x"), true},
		{"format equal", m("type", "string", "format", "x"), m("type", "string", "format", "x"), true},
		{"format missing inner", m("type", "string", "format", "x"), m("type", "string"), false},
		{"format differs", m("type", "string", "format", "x"), m("type", "string", "format", "y"), false},
		{"integer equal", m("type", "integer", "min", n(0), "max", n(5)), m("type", "integer", "min", n(0), "max", n(5)), true},
		{"integer narrower", m("type", "integer", "min", n(0), "max", n(5)), m("type", "integer", "min", n(1), "max", n(4)), true},
		{"integer min below", m("type", "integer", "min", n(0), "max", n(5)), m("type", "integer", "min", n(-1), "max", n(5)), false},
		{"integer max above", m("type", "integer", "min", n(0), "max", n(5)), m("type", "integer", "min", n(0), "max", n(6)), false},
		{"integer unbounded outer", m("type", "integer"), m("type", "integer", "min", n(3)), true},
		{"integer unbounded inner", m("type", "integer", "min", n(0)), m("type", "integer"), false},
		{"integer unbounded max inner", m("type", "integer", "max", n(0)), m("type", "integer"), false},
		{"duration equal", m("type", "duration", "min", n(1), "max", n(9)), m("type", "duration", "min", n(1), "max", n(9)), true},
		{"duration min below", m("type", "duration", "min", n(1), "max", n(9)), m("type", "duration", "min", n(0), "max", n(9)), false},
		{"duration max above", m("type", "duration", "max", n(9)), m("type", "duration", "max", n(10)), false},
		{"duration negative min is zero", m("type", "duration", "min", n(0)), m("type", "duration", "min", n(-5)), true},
		{"set subset", m("type", "set", "values", []any{"a", "b"}), m("type", "set", "values", []any{"a"}), true},
		{"set not subset", m("type", "set", "values", []any{"a"}), m("type", "set", "values", []any{"b"}), false},
		{"set min below", m("type", "set", "values", []any{"a", "b"}, "min_items", n(1)), m("type", "set", "values", []any{"a", "b"}), false},
		{"set max over", m("type", "set", "values", []any{"a", "b"}, "max_items", n(1)), m("type", "set", "values", []any{"a", "b"}), false},
		{"set max equal", m("type", "set", "values", []any{"a", "b"}, "max_items", n(2)), m("type", "set", "values", []any{"a", "b"}), true},
		{"array default string", m("type", "array"), m("type", "array"), true},
		{"array items differ", m("type", "array", "items", "integer"), m("type", "array"), false},
		{"array items differ rev", m("type", "array"), m("type", "array", "items", "integer"), false},
		{"array both integer", m("type", "array", "items", "integer"), m("type", "array", "items", "integer"), true},
		{"array min_items below", m("type", "array", "min_items", n(1)), m("type", "array"), false},
		{"array min_items equal", m("type", "array", "min_items", n(1)), m("type", "array", "min_items", n(1)), true},
		{"array max_items default over", m("type", "array"), m("type", "array", "max_items", n(65)), false},
		{"array max_items default equal", m("type", "array"), m("type", "array", "max_items", n(64)), true},
		{"array max_items outer smaller", m("type", "array", "max_items", n(10)), m("type", "array"), false},
		{"array max_items equal", m("type", "array", "max_items", n(10)), m("type", "array", "max_items", n(10)), true},
		{"array integer min below", m("type", "array", "items", "integer", "min", n(1)), m("type", "array", "items", "integer", "min", n(0)), false},
		{"array integer max above", m("type", "array", "items", "integer", "max", n(1)), m("type", "array", "items", "integer", "max", n(2)), false},
		{"array integer ok", m("type", "array", "items", "integer", "min", n(0), "max", n(5)), m("type", "array", "items", "integer", "min", n(1), "max", n(5)), true},
		{"array integer ignores max_len", m("type", "array", "items", "integer", "max_len", n(1)), m("type", "array", "items", "integer", "max_len", n(9)), true},
		{"array len over", m("type", "array", "max_len", n(5)), m("type", "array", "max_len", n(6)), false},
		{"array len equal", m("type", "array", "max_len", n(5)), m("type", "array", "max_len", n(5)), true},
		{"array len default over", m("type", "array"), m("type", "array", "max_len", n(1025)), false},
		{"array len default equal", m("type", "array"), m("type", "array", "max_len", n(1024)), true},
		{"boolean", m("type", "boolean"), m("type", "boolean"), true},
		{"date", m("type", "date"), m("type", "date"), true},
	} {
		if got := adDomainContains(c.outer, c.inner); got != c.want {
			t.Fatalf("%s: %v", c.name, got)
		}
	}
	_ = math.Inf
}

func TestAdCallsContained(t *testing.T) {
	p := func(req bool) map[string]any {
		m := map[string]any{"type": "boolean"}
		if req {
			m["required"] = true
		}
		return m
	}
	for _, c := range []struct {
		name         string
		outer, inner map[string]any
		want         bool
	}{
		{"same", map[string]any{"a": p(false)}, map[string]any{"a": p(false)}, true},
		{"inner has a param outer lacks", map[string]any{}, map[string]any{"a": p(false)}, false},
		{"outer requires, inner lacks", map[string]any{"a": p(true)}, map[string]any{}, false},
		{"outer requires, inner optional", map[string]any{"a": p(true)}, map[string]any{"a": p(false)}, false},
		{"outer requires, inner requires", map[string]any{"a": p(true)}, map[string]any{"a": p(true)}, true},
		{"outer optional absent in inner", map[string]any{"a": p(false)}, map[string]any{}, true},
		{"domain too wide", map[string]any{"a": map[string]any{"type": "integer", "max": jsNumber(1)}}, map[string]any{"a": map[string]any{"type": "integer"}}, false},
	} {
		if got := adCallsContained(c.outer, c.inner); got != c.want {
			t.Fatalf("%s: %v", c.name, got)
		}
	}
	a, b := map[string]any{"x": p(false)}, map[string]any{"x": p(false), "y": p(false)}
	if adCallSetRel(a, a) != relEq || adCallSetRel(a, b) != relWiden || adCallSetRel(b, a) != relNarrow {
		t.Fatal("adCallSetRel")
	}
	if adCallSetRel(map[string]any{"x": p(false)}, map[string]any{"y": p(false)}) != relInc {
		t.Fatal("adCallSetRel incomparable")
	}
}

func TestAdParamAttrRels(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"sensitivity": "free", "tags": []any{"pii"}, "accumulates": []any{}}
	}
	kinds := func(rs []adAttr) string {
		var b strings.Builder
		for _, r := range rs {
			b.WriteString(r.k + "=" + string(r.r) + ";")
		}
		return b.String()
	}
	if got := kinds(adParamAttrRels(base(), base())); got != "sensitivity=eq;tags=eq;provenance_min=eq;accumulates=eq;" {
		t.Fatal(got)
	}
	n := base()
	n["role"], n["unit"], n["default"] = "r", "u", jsNumber(1)
	n["sensitivity"], n["tags"] = "critical", []any{"pii", "phi"}
	n["provenance_min"] = "first_party"
	n["accumulates"] = []any{"x"}
	if got := kinds(adParamAttrRels(base(), n)); got != "role=inc;sensitivity=narrow;tags=narrow;provenance_min=narrow;unit=inc;accumulates=narrow;default=inc;" {
		t.Fatal(got)
	}
	d := base()
	d["principal_neutral_default"] = true
	if got := kinds(adParamAttrRels(base(), d)); !strings.HasSuffix(got, "default=inc;") {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(adStrs(map[string]any{"k": []any{"a", "b"}}, "k"), []string{"a", "b"}) || adStrs(map[string]any{}, "k") != nil && len(adStrs(map[string]any{}, "k")) != 0 {
		t.Fatal("adStrs")
	}
}
