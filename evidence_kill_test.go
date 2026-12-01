package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func evidPanicMsg(f func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			if t, ok := r.(evidThrow); ok {
				msg = t.msg
			} else {
				msg = "other panic"
			}
		}
	}()
	f()
	return ""
}

func TestEvidTry(t *testing.T) {
	if r, err := evidTry(func() any { return 5 }); err != nil || r != 5 {
		t.Fatalf("%v %v", r, err)
	}
	if r, err := evidTry(func() any { evidRaise("thrown"); return 1 }); err == nil || err.Error() != "thrown" || r != nil {
		t.Fatalf("%v %v", r, err)
	}
	if r, err := evidTry(func() any { panic("boom") }); err == nil || err.Error() != "evidence: boom" || r != nil {
		t.Fatalf("%v %v", r, err)
	}
}

func TestEvidReads(t *testing.T) {
	arr := []any{"a", "b"}
	for _, c := range []struct {
		o    any
		k    string
		want any
	}{
		{map[string]any{"k": 1}, "k", 1}, {map[string]any{}, "k", evidUndef}, {map[string]any{"k": nil}, "k", nil},
		{arr, "length", jsNumber(2)}, {arr, "1", "b"}, {arr, "2", evidUndef}, {arr, "01", evidUndef}, {arr, "x", evidUndef},
		{"abc", "length", jsNumber(3)}, {"\U0001F600", "length", jsNumber(2)}, {"abc", "0", evidUndef}, {jsNumber(1), "length", evidUndef}, {nil, "k", evidUndef},
	} {
		if got := evidGet(c.o, c.k); got != c.want && !reflect.DeepEqual(got, c.want) {
			t.Fatalf("evidGet(%v,%q) = %v", c.o, c.k, got)
		}
	}
	if m := evidPanicMsg(func() { evidRd(nil, "k") }); m != "Cannot read properties of null (reading 'k')" {
		t.Fatal(m)
	}
	if m := evidPanicMsg(func() { evidRd(evidUndef, "k") }); m != "Cannot read properties of undefined (reading 'k')" {
		t.Fatal(m)
	}
	if evidRd(map[string]any{"k": 2}, "k") != 2 {
		t.Fatal("evidRd")
	}
	if evidStr(evidUndef) != "undefined" || evidStr(nil) != "null" || evidStr("x") != "x" || evidStr(jsNumber(2)) != "2" {
		t.Fatal("evidStr")
	}
	if evidTruthy(evidUndef) || evidTruthy(nil) || evidTruthy("") || !evidTruthy("a") || !evidTruthy(jsNumber(1)) {
		t.Fatal("evidTruthy")
	}
	if !math.IsNaN(evidToNum(evidUndef)) || evidToNum(jsNumber(3)) != 3 || evidToNum("4") != 4 {
		t.Fatal("evidToNum")
	}
	if !evidIsOne(jsNumber(1)) || evidIsOne(jsNumber(2)) || evidIsOne("1") || !evidIsStr("") || evidIsStr(1) {
		t.Fatal("evidIsOne/evidIsStr")
	}
}

func TestEvidOrdering(t *testing.T) {
	for _, c := range []struct {
		a, b any
		less bool
	}{
		{"a", "b", true}, {"b", "a", false}, {"a", "a", false}, {"2", jsNumber(10), true}, {jsNumber(10), "2", false}, {jsNumber(1), jsNumber(2), true},
		{jsNumber(2), jsNumber(2), false}, {"\U0001F600", "￿", true}, {evidUndef, jsNumber(1), false}, {jsNumber(1), evidUndef, false},
		{[]any{"a"}, "b", true}, {map[string]any{}, "[object Pbject]", true},
	} {
		if got := evidLess(c.a, c.b); got != c.less {
			t.Fatalf("evidLess(%v,%v) = %v", c.a, c.b, got)
		}
	}
	if evidCmp("a", "b") != -1 || evidCmp("b", "a") != 1 || evidCmp("a", "a") != 0 || evidCmp(evidUndef, jsNumber(1)) != 0 {
		t.Fatal("evidCmp")
	}
	if evidSub(jsNumber(5), jsNumber(2)) != 3 || !math.IsNaN(evidSub(evidUndef, jsNumber(1))) {
		t.Fatal("evidSub")
	}
	called := 0
	rest := func() float64 { called++; return 9 }
	if evidOr(3, rest) != 3 || called != 0 || evidOr(0, rest) != 9 || evidOr(math.NaN(), rest) != 9 || evidOr(-1, rest) != -1 || called != 2 {
		t.Fatal("evidOr")
	}
	l := []any{"c", "a", "b"}
	evidSort(l, evidCmp)
	if !reflect.DeepEqual(l, []any{"a", "b", "c"}) {
		t.Fatalf("%v", l)
	}
	if m := evidPanicMsg(func() { evidSort("x", evidCmp) }); m != "sort is not a function" {
		t.Fatal(m)
	}
	evidSortSet(nil)
	evidSortSet(evidUndef)
	set := []any{"b", "a"}
	evidSortSet(set)
	if !reflect.DeepEqual(set, func() []any {
		x, y := evidHash("a"), evidHash("b")
		if x < y {
			return []any{"a", "b"}
		}
		return []any{"b", "a"}
	}()) {
		t.Fatalf("%v", set)
	}
}

func TestEvidSpreadAndPlain(t *testing.T) {
	src := map[string]any{"a": 1}
	cp := evidSpread(src)
	cp["z"] = 2
	if len(src) != 1 || !reflect.DeepEqual(evidSpread([]any{"x", "y"}), map[string]any{"0": "x", "1": "y"}) ||
		!reflect.DeepEqual(evidSpread("ab"), map[string]any{"0": "a", "1": "b"}) || len(evidSpread("\U0001F600")) != 2 ||
		len(evidSpread(jsNumber(1))) != 0 || len(evidSpread(nil)) != 0 {
		t.Fatal("evidSpread")
	}
	in := map[string]any{"l": []any{jsNumber(1.0), math.NaN(), math.Inf(1), math.Copysign(0, -1), "s", true, nil}, "m": map[string]any{"n": jsNumber(0)}}
	out := evidPlain(in).(map[string]any)
	want := []any{jsNumber(1), nil, nil, jsNumber(0), "s", true, nil}
	if !reflect.DeepEqual(out["l"], want) || !reflect.DeepEqual(out["m"], map[string]any{"n": jsNumber(0)}) {
		t.Fatalf("%v", out)
	}
	out["l"].([]any)[0] = "changed"
	if in["l"].([]any)[0] == "changed" {
		t.Fatal("evidPlain must copy")
	}
	if got := evidPlain(struct{}{}); got != struct{}{} {
		t.Fatalf("%v", got)
	}
	if got := evidPlain(jsNumber(0.5)); got != jsNumber(0.5) {
		t.Fatalf("%v", got)
	}
}

func TestEvidLeafCaps(t *testing.T) {
	const p = "env.acc.x.post"
	leaf := func(op string, v any) map[string]any { return map[string]any{"field": p, "op": op, "value": v} }
	got := evidLeafCaps([]any{leaf("lte", jsNumber(5)), leaf("lt", jsNumber(10)), leaf("eq", jsNumber(1)), leaf("lte", "7"),
		map[string]any{"field": "other", "op": "lte", "value": jsNumber(1)}, map[string]any{"field": p, "op": "lte", "value": jsNumber(2), "ref": "r"}}, p)
	if !reflect.DeepEqual(got, []float64{5, 9}) {
		t.Fatalf("%v", got)
	}
	if got := evidLeafCaps([]any{"junk", leaf("lte", jsNumber(4))}, p); !reflect.DeepEqual(got, []float64{4}) {
		t.Fatalf("a non-object condition is skipped, not the rest: %v", got)
	}
	if got := evidLeafCaps([]any{map[string]any{"all_of": []any{leaf("lte", jsNumber(3)), leaf("lt", jsNumber(2))}}}, p); !reflect.DeepEqual(got, []float64{3, 1}) {
		t.Fatalf("all_of: %v", got)
	}
	for _, g := range []map[string]any{{"any_of": []any{leaf("lte", jsNumber(3))}}, {"not": leaf("lte", jsNumber(3))}, {"not": leaf("lte", jsNumber(3)), "all_of": nil}} {
		if got := evidLeafCaps([]any{g, leaf("lte", jsNumber(8))}, p); !reflect.DeepEqual(got, []float64{8}) {
			t.Fatalf("%v: %v", g, got)
		}
	}
	for _, c := range []any{nil, "abc", evidUndef, []any{}} {
		if got := evidLeafCaps(c, p); len(got) != 0 {
			t.Fatalf("%v: %v", c, got)
		}
	}
	if m := evidPanicMsg(func() { evidLeafCaps(jsNumber(3), p) }); m != "conds is not iterable" {
		t.Fatal(m)
	}
}

func TestEvidSeqAndEffectKey(t *testing.T) {
	cav := func(typ string, seq any) any {
		m := map[string]any{"type": typ}
		if seq != nil {
			m["seq"] = seq
		}
		return m
	}
	for _, c := range []struct {
		caveats []any
		want    float64
	}{
		{[]any{cav("x", nil), cav("intent_session", jsNumber(3))}, 3},
		{[]any{cav("intent_session", jsNumber(3)), cav("intent_session", jsNumber(5))}, 3},
		{[]any{cav("intent_session", jsNumber(1.5))}, maxSafeInt},
		{[]any{cav("intent_session", nil)}, maxSafeInt},
		{[]any{cav("x", jsNumber(2))}, maxSafeInt},
		{[]any{}, maxSafeInt},
	} {
		if got := evidSeqOf(map[string]any{"caveats": c.caveats}); got != c.want {
			t.Fatalf("%v: %v", c.caveats, got)
		}
	}
	if m := evidPanicMsg(func() { evidSeqOf(map[string]any{"caveats": "x"}) }); m != "c.caveats.find is not a function" {
		t.Fatal(m)
	}
	if evidEffectKey(map[string]any{"a": jsNumber(1), "params": map[string]any{"p": 1}}) != evidHash(map[string]any{"a": jsNumber(1)}) {
		t.Fatal("params are dropped from the effect key")
	}
	for _, bad := range []any{nil, evidUndef} {
		if m := evidPanicMsg(func() { evidEffectKey(bad) }); !strings.HasPrefix(m, "Cannot destructure") {
			t.Fatal(m)
		}
	}
}
