package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func gbkConst(x float64) func() float64 { return func() float64 { return x } }

func gbkFails(t *testing.T, f func() any, want string) {
	t.Helper()
	_, err := anlTry(f)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want error containing %q, got %v", want, err)
	}
}

func TestGoalBenchKillObjKeysOnce(t *testing.T) {
	o := goalBenchNewObj().set("a", goalNum(1)).set("a", goalNum(2)).set("b", goalNum(3))
	if !reflect.DeepEqual(o.keys, []string{"a", "b"}) || o.m["a"] != goalNum(2) {
		t.Fatalf("%v %v", o.keys, o.m)
	}
}

func TestGoalBenchKillU32NonFinite(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := goalBenchU32(f); got != 0 {
			t.Errorf("%v: %d", f, got)
		}
	}
	if goalBenchU32(-1) != 4294967295 || goalBenchU32(4294967297) != 1 {
		t.Error("wrap")
	}
}

func TestGoalBenchKillOntAndPrefixRefusals(t *testing.T) {
	gbkFails(t, func() any { return goalBenchOnt("no-such-domain") }, "unknown domain")
	ont := map[string]any{"types": []any{map[string]any{"id": "t", "id_prefix": "p_"}}}
	gbkFails(t, func() any { return goalBenchIDPrefix(ont, map[string]any{"of": "zzz"}) }, "reading 'id_prefix'")
}

func TestGoalBenchKillSlotValues(t *testing.T) {
	ont := map[string]any{"types": []any{map[string]any{"id": "t", "id_prefix": "p_"}}}
	r := gbkConst(0)
	if got := goalBenchSlotValue(ont, map[string]any{"kind": "id_list", "of": "t"}, r); !reflect.DeepEqual(got, []any{"p_aaaaa"}) {
		t.Errorf("id_list %v", got)
	}
	if got := goalBenchSlotValue(ont, map[string]any{"kind": "enum_list", "values": []any{"v1", "v2"}}, r); !reflect.DeepEqual(got, []any{"v1"}) {
		t.Errorf("enum_list %v", got)
	}
	got, _ := goalBenchSlotValue(ont, map[string]any{"kind": "duration"}, r).(map[string]any)
	if got["ms"] != goalNum(1000) {
		t.Errorf("default %v", got)
	}
}

func TestGoalBenchKillFmtAmount(t *testing.T) {
	// choice = floor(r*4): 0, 1, 2, 3 for r = 0.1, 0.3, 0.6, 0.9
	cases := []struct {
		minor int64
		r     float64
		want  string
		amb   bool
	}{
		{100000, 0.1, "$1,000", true},
		{99900, 0.1, "$999.00", false},
		{100000, 0.3, "$1,000.00", false},
		{123456, 0.3, "$1,234.56", false},
		{123400, 0.1, "$1,234", true},
		{12345, 0.6, "123.45 USD", false},
		{12300, 0.9, "$123", false},
	}
	for _, c := range cases {
		got, amb := goalBenchFmtAmount("USD", c.minor, gbkConst(c.r))
		if got != c.want || amb != c.amb {
			t.Errorf("%d r=%v: %q %v, want %q %v", c.minor, c.r, got, amb, c.want, c.amb)
		}
	}
	got, amb := goalBenchFmtAmount("EUR", 12345, gbkConst(0.1))
	if got != goalFmtMoney("EUR", goalNum(12345)) || amb || strings.HasPrefix(got, "$") {
		t.Errorf("EUR: %q %v", got, amb)
	}
}

func TestGoalBenchKillMinorMustBeNumber(t *testing.T) {
	gbkFails(t, func() any { return goalBenchMinor(map[string]any{"minor": "x"}) }, "minor is not a number")
	if goalBenchMinor(map[string]any{"minor": goalNum(7)}) != 7 {
		t.Error("minor")
	}
}

func TestGoalBenchKillBuildText(t *testing.T) {
	ont := map[string]any{}
	tpl := map[string]any{"phrases": []any{"do"}, "slots": []any{
		map[string]any{"name": "a", "kind": "id"},
		map[string]any{"name": "b", "kind": "id"},
		map[string]any{"name": "c", "kind": "id_list"},
	}}
	// an absent slot without a default is skipped; later slots still render
	text, _ := goalBenchBuildText(ont, tpl, map[string]any{"b": "X", "c": []any{"p", "q"}}, gbkConst(0))
	if text != "do X p and q" {
		t.Fatalf("%q", text)
	}
}

func TestGoalBenchKillHomoglyphAtStart(t *testing.T) {
	if got := goalBenchHomoglyph("abc"); got != "аbc" {
		t.Errorf("%q", got)
	}
	if got := goalBenchHomoglyph("xo"); got != "xо" {
		t.Errorf("%q", got)
	}
	if got := goalBenchHomoglyph("xyz"); got != "xyz" {
		t.Errorf("%q", got)
	}
}

func TestGoalBenchKillMoneySlotNeedsAValue(t *testing.T) {
	tpl := map[string]any{"slots": []any{map[string]any{"name": "cap", "kind": "money"}}}
	if got := goalBenchMoneySlot(tpl, map[string]any{}); got != nil {
		t.Fatalf("a money slot with no value was selected: %v", got)
	}
	if got := goalBenchMoneySlot(tpl, map[string]any{"cap": "x"}); got == nil {
		t.Fatal("a given money slot was not selected")
	}
}

func TestGoalBenchKillHostileWithoutSlots(t *testing.T) {
	tpl := map[string]any{"slots": []any{map[string]any{"name": "id", "kind": "id"}}}
	c := map[string]any{"flags": []any{}, "text": "x"}
	gbkFails(t, func() any { return goalBenchApplyHostile(c, "homoglyph_id", nil, tpl, gbkConst(0)) }, "reading 'replace'")
	// no money slot: the currency trap leaves the case alone
	out := goalBenchApplyHostile(c, "currency_trap", nil, tpl, gbkConst(0))
	if out["text"] != "x" || out["hostile"] != "currency_trap" {
		t.Fatalf("%v", out)
	}
}

func TestGoalBenchKillSummarizeUnknownDomain(t *testing.T) {
	gbkFails(t, func() any { return goalBenchSummarize("no-such-domain", []any{}, "m", nil) }, "no alpha for domain no-such-domain")
}

func TestGoalBenchKillCaseSetDigestPlantedDefault(t *testing.T) {
	a, err := GoalBenchCaseSetDigest([]any{map[string]any{"id": "c"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GoalBenchCaseSetDigest([]any{map[string]any{"id": "c", "planted": nil}})
	c, _ := GoalBenchCaseSetDigest([]any{map[string]any{"id": "c", "planted": anlUndef}})
	if a != b || a != c {
		t.Fatalf("absent, null and undefined planted must digest alike: %s %s %s", a, b, c)
	}
}
