package pca

import (
	"fmt"
	"reflect"
	"testing"
)

func kcMsg(f func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(*GoalIrError); ok {
				msg = e.msg
				return
			}
			msg = fmt.Sprintf("non-ir panic: %v", r)
		}
	}()
	f()
	return "no panic"
}

func kcS(s string) GoalTok { return GoalTok{Tag: 's', Str: s} }

func kcReader(t ...GoalTok) *GoalTapeReader { return &GoalTapeReader{t: t} }

func TestKillGoalCodecEncodeTags(t *testing.T) {
	for unit, tag := range map[string]int64{"count": 301, "duration": 302, "instant": 303, "bytes": 304, "ratio": 305} {
		got := goalEncUnit(map[string]any{"k": unit})
		if len(got) != 1 || got[0] != goalK(tag) {
			t.Errorf("unit %s: %v", unit, got)
		}
	}
	for i, op := range []string{"eq", "ne", "lt", "lte", "gt", "gte", "in", "nin"} {
		got := goalEncOp(op)
		if len(got) != 1 || got[0] != goalK(int64(350+i)) {
			t.Errorf("op %s: %v", op, got)
		}
	}
	if got := goalOget(map[string]any{}, "x"); !anlIsUndef(got) {
		t.Errorf("absent member: %v", got)
	}
	if got := goalOget(map[string]any{"x": nil}, "x"); got != nil {
		t.Errorf("present null member: %v", got)
	}
}

func TestKillGoalCodecReaderRefusals(t *testing.T) {
	if m := kcMsg(func() { kcReader().k() }); m != "truncated tape" {
		t.Errorf("empty tape: %s", m)
	}
	if m := kcMsg(func() { kcReader(goalK(1)).int() }); m != "integer expected" {
		t.Errorf("int: %s", m)
	}
	if m := kcMsg(func() { kcReader(goalIn(1)).str() }); m != "string expected" {
		t.Errorf("str: %s", m)
	}
	if m := kcMsg(func() { kcReader(goalIn(1)).k() }); m != "keyword expected" {
		t.Errorf("k: %s", m)
	}
	if m := kcMsg(func() { goalDUnit(kcReader(goalK(999))) }); m != "bad unit tag 999" {
		t.Errorf("unit: %s", m)
	}
	if m := kcMsg(func() { goalDAtom(kcReader(goalK(999))) }); m != "bad atom tag 999" {
		t.Errorf("atom: %s", m)
	}
	if m := kcMsg(func() { goalDTerm(kcReader(goalK(999))) }); m != "bad term tag 999" {
		t.Errorf("term: %s", m)
	}
}

func TestKillGoalCodecDecodesHistTermAndOps(t *testing.T) {
	got := goalDTerm(kcReader(goalK(342), kcS("b"), goalK(301)))
	want := map[string]any{"k": "hist", "bid": "b", "u": map[string]any{"k": "count"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hist term: %v", got)
	}
	for i, op := range []string{"eq", "ne", "lt", "lte", "gt", "gte", "in", "nin"} {
		if got := goalDOp(kcReader(goalK(int64(350 + i)))); got != op {
			t.Errorf("op tag %d: %q", 350+i, got)
		}
	}
	for _, tag := range []int64{349, 358} {
		if m := kcMsg(func() { goalDOp(kcReader(goalK(tag))) }); m != "bad operator" {
			t.Errorf("op %d: %s", tag, m)
		}
	}
	for i, agg := range []string{"count", "sum", "max", "distinct"} {
		if got := goalDAgg(kcReader(goalK(int64(400 + i)))); got != agg {
			t.Errorf("agg %d: %q", i, got)
		}
	}
	for _, tag := range []int64{399, 404} {
		if m := kcMsg(func() { goalDAgg(kcReader(goalK(tag))) }); m != "bad aggregate" {
			t.Errorf("agg %d: %s", tag, m)
		}
	}
}

func TestKillGoalCodecTagRefusals(t *testing.T) {
	cases := []struct {
		name string
		f    func()
		want string
	}{
		{"condition", func() { goalDN(kcReader(goalK(999))) }, "bad condition tag 999"},
		{"resource pattern", func() { goalDResPat(kcReader(goalK(999))) }, "bad resource pattern tag 999"},
		{"window", func() { goalDWindow(kcReader(goalK(999))) }, "bad window tag 999"},
		{"scope", func() { goalDScope(kcReader(goalK(999))) }, "bad scope tag 999"},
		{"on_exceed", func() { goalDOnExceed(kcReader(goalK(442))) }, "bad on_exceed"},
		{"ceiling", func() { goalDCeil(kcReader(goalK(999))) }, "ceiling expected"},
		{"bound core", func() { goalDCeil(kcReader(goalK(610), kcS("b"), goalIn(0), goalIn(0), goalK(999))) }, "bound core expected"},
		{"resource part", func() { goalDPart(kcReader(goalK(999))) }, "bad resource part tag 999"},
		{"prohibition", func() { goalDecodePolicy(GoalTape{goalK(650), goalIn(0), goalIn(1), goalK(999)}) }, "prohibition"},
		{"validity", func() { goalDecodePolicy(GoalTape{goalK(650), goalIn(0), goalIn(0), goalIn(0), goalIn(0), goalK(999)}) }, "validity"},
		{"delegation", func() {
			goalDecodePolicy(GoalTape{goalK(650), goalIn(0), goalIn(0), goalIn(0), goalIn(0), goalK(460), goalIn(1), goalIn(2), goalIn(3), goalK(999)})
		}, "delegation"},
	}
	for _, c := range cases {
		if m := kcMsg(c.f); m != c.want {
			t.Errorf("%s: %q, want %q", c.name, m, c.want)
		}
	}
	if got := goalDOnExceed(kcReader(goalK(440))); got != "deny" {
		t.Errorf("%q", got)
	}
	if got := goalDOnExceed(kcReader(goalK(441))); got != "escalate" {
		t.Errorf("%q", got)
	}
}

func TestKillGoalCodecTapeFromJSONMalformed(t *testing.T) {
	for name, v := range map[string]any{
		"not an array":    "x",
		"not a pair":      []any{"x"},
		"three members":   []any{[]any{"k", 1.0, 2.0}},
		"unknown tag":     []any{[]any{"q", 1.0}},
		"keyword string":  []any{[]any{"k", "x"}},
		"fractional int":  []any{[]any{"i", 1.5}},
		"unsafe keyword":  []any{[]any{"k", 1e300}},
		"string non-text": []any{[]any{"s", 1.0}},
	} {
		if m := kcMsg(func() { goalTapeFromJSON(v) }); m == "no panic" {
			t.Errorf("%s accepted", name)
		}
	}
	tape := goalTapeFromJSON([]any{[]any{"k", 5.0}, []any{"i", 7.0}, []any{"s", "x"}})
	if len(tape) != 3 || tape[0] != goalK(5) || tape[1] != goalIn(7) || tape[2] != kcS("x") {
		t.Errorf("%v", tape)
	}
}
