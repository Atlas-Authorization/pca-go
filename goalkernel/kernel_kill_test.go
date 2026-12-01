//go:build pcagoalkernel

package goalkernel

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestFirstAndDecision(t *testing.T) {
	if _, err := first(nil); err != ErrRejected {
		t.Fatalf("empty: %v", err)
	}
	if _, err := first(Tape{K(0)}); err != ErrRejected {
		t.Fatalf("keyword first: %v", err)
	}
	if n, err := first(Tape{I(5), K(1)}); err != nil || n != 5 {
		t.Fatalf("%d %v", n, err)
	}
	for n, want := range map[int64]string{2: "allow", 1: "escalate", 0: "deny", 3: "deny", -1: "deny"} {
		if got := decision(n); got != want {
			t.Fatalf("decision(%d) = %s", n, got)
		}
	}
}

func TestReasonsBounds(t *testing.T) {
	ok := []struct {
		in   Tape
		want []string
	}{
		{Tape{I(1), I(0)}, []string{}},
		{Tape{I(1), I(1), S("a")}, []string{"a"}},
		{Tape{I(1), I(2), S("a"), S("b"), S("c")}, []string{"a", "b"}},
	}
	for _, c := range ok {
		got, err := reasons(c.in)
		if err != nil || got == nil || !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%v: %#v %v", c.in, got, err)
		}
	}
	for _, bad := range []Tape{nil, {I(1)}, {I(1), K(0)}, {I(1), I(-1)}, {I(1), I(1)}, {I(1), I(2), S("a")}} {
		if _, err := reasons(bad); err != ErrRejected {
			t.Fatalf("%v accepted: %v", bad, err)
		}
	}
}

func TestToDafnyBounds(t *testing.T) {
	for _, v := range []int64{maxSafe, -maxSafe, 0} {
		for _, tag := range []byte{'k', 'i'} {
			if _, err := toDafny(Tape{{Tag: tag, Int: v}}); err != nil {
				t.Fatalf("%c%d refused: %v", tag, v, err)
			}
		}
	}
	for _, v := range []int64{maxSafe + 1, -maxSafe - 1} {
		for _, tag := range []byte{'k', 'i'} {
			_, err := toDafny(Tape{{Tag: tag, Int: v}})
			if err == nil || !strings.Contains(err.Error(), "is not a safe integer") {
				t.Fatalf("%c%d: %v", tag, v, err)
			}
		}
	}
	if _, err := toDafny(Tape{{Tag: 'z'}}); err == nil || !strings.Contains(err.Error(), "unknown token tag") {
		t.Fatalf("unknown tag: %v", err)
	}
	if _, err := toDafny(Tape{S("a\U0001F600")}); err != nil {
		t.Fatal(err)
	}
}

func TestCallRefusesEveryBadTape(t *testing.T) {
	bad := Tape{K(maxSafe + 1)}
	good := Tape{}
	for _, c := range []struct {
		op             string
		g, o, act, his Tape
	}{
		{"typecheck", bad, good, nil, nil},
		{"typecheck", good, bad, nil, nil},
		{"decideg", good, good, bad, nil},
		{"decideg", good, good, nil, bad},
		{"decidep", good, good, bad, nil},
		{"decidep", good, good, nil, bad},
	} {
		out, err := Call(c.op, c.g, c.o, c.act, c.his)
		if err == nil || out != nil || !strings.Contains(err.Error(), "not a safe integer") {
			t.Fatalf("%s: %v %v", c.op, out, err)
		}
	}
	if _, err := Call("nope", good, good, nil, nil); err == nil || !strings.Contains(err.Error(), `unknown op "nope"`) {
		t.Fatalf("unknown op: %v", err)
	}
}

func TestMalformedTapesAreRejectedByTypedFrontDoor(t *testing.T) {
	g := Tape{I(7)}
	if _, err := CompileGoal(g, Tape{}); err != ErrRejected {
		t.Fatalf("CompileGoal: %v", err)
	}
	if _, err := DecideGoal(g, Tape{}, Tape{}, Tape{}); err != ErrRejected {
		t.Fatalf("DecideGoal: %v", err)
	}
	if _, err := DecidePolicy(g, Tape{}, Tape{}, Tape{}); err != ErrRejected {
		t.Fatalf("DecidePolicy: %v", err)
	}
	if _, err := RenderTape(g); err != ErrRejected {
		t.Fatalf("RenderTape: %v", err)
	}
}

func strsOf(t Tape) []string {
	out := []string{}
	for _, x := range t {
		out = append(out, x.Str)
	}
	return out
}

// The typed front door must decode the corpus tapes exactly as the tape layout says (an oracle written from the layout, not the source).
func TestTypedFrontDoorMatchesCorpusLayout(t *testing.T) {
	for _, c := range loadCorpus(t) {
		var gs, os_ string
		var probes [][2]string
		if len(c.Args) != 3 || json.Unmarshal(c.Args[0], &gs) != nil || json.Unmarshal(c.Args[1], &os_) != nil || json.Unmarshal(c.Args[2], &probes) != nil {
			t.Fatalf("%s: bad args", c.Name)
		}
		g, o := mustTape(t, gs), mustTape(t, os_)

		tc := mustTape(t, c.Out.Typecheck)
		rs, err := Typecheck(g, o)
		switch {
		case tc[0] == I(0):
			if err != nil || rs == nil || len(rs) != 0 {
				t.Fatalf("%s Typecheck ok: %#v %v", c.Name, rs, err)
			}
		case tc[0] == I(1):
			if err != nil || !reflect.DeepEqual(rs, strsOf(tc[2:2+tc[1].Int])) {
				t.Fatalf("%s Typecheck reasons: %#v %v", c.Name, rs, err)
			}
		default:
			if err != ErrRejected {
				t.Fatalf("%s Typecheck: %v", c.Name, err)
			}
		}

		cp := mustTape(t, c.Out.Compile)
		cr, err := CompileGoal(g, o)
		switch {
		case cp[0] == I(0):
			if err != nil || !cr.OK || TapeToText(cr.Policy) != TapeToText(cp[1:]) || cr.Reasons != nil {
				t.Fatalf("%s CompileGoal ok: %+v %v", c.Name, cr, err)
			}
		case cp[0] == I(1):
			if err != nil || cr.OK || cr.Policy != nil || !reflect.DeepEqual(cr.Reasons, strsOf(cp[2:2+cp[1].Int])) {
				t.Fatalf("%s CompileGoal reasons: %+v %v", c.Name, cr, err)
			}
		default:
			if err != ErrRejected {
				t.Fatalf("%s CompileGoal: %v", c.Name, err)
			}
		}

		rt := mustTape(t, c.Out.Render)
		rr, err := RenderTape(g)
		if rt[0] == I(0) {
			if err != nil || TapeToText(rr) != TapeToText(rt[1:]) {
				t.Fatalf("%s RenderTape: %v", c.Name, err)
			}
		} else if err != ErrRejected || rr != nil {
			t.Fatalf("%s RenderTape reject: %v", c.Name, err)
		}

		for i, p := range probes {
			a, h := mustTape(t, p[0]), mustTape(t, p[1])
			dgT := mustTape(t, c.Out.Probes[i][0])
			dg, err := DecideGoal(g, o, a, h)
			if dgT[0] == I(0) && len(dgT) >= 2 && dgT[1].Tag == 'i' {
				if err != nil || dg != decision(dgT[1].Int) {
					t.Fatalf("%s#%d DecideGoal: %s %v", c.Name, i, dg, err)
				}
			} else if err != ErrRejected || dg != "" {
				t.Fatalf("%s#%d DecideGoal reject: %q %v", c.Name, i, dg, err)
			}

			dpT := mustTape(t, c.Out.Probes[i][1])
			dp, err := DecidePolicy(g, o, a, h)
			switch {
			case dpT[0] == I(1):
				if err != nil || dp.OK || !reflect.DeepEqual(dp.Reasons, strsOf(dpT[2:2+dpT[1].Int])) {
					t.Fatalf("%s#%d DecidePolicy reasons: %+v %v", c.Name, i, dp, err)
				}
			case dpT[0] == I(0) && len(dpT) >= 5:
				n := dpT[3].Int
				want := PolicyDecision{OK: true, Decision: decision(dpT[1].Int), WitnessChecked: dpT[4+n].Int == 1}
				if want.Decision == "allow" {
					want.Witness = &Witness{Gid: dpT[2].Str, Bids: strsOf(dpT[4 : 4+n])}
				}
				if err != nil || !reflect.DeepEqual(dp, want) {
					t.Fatalf("%s#%d DecidePolicy: %+v want %+v %v", c.Name, i, dp, want, err)
				}
			default:
				if err != ErrRejected {
					t.Fatalf("%s#%d DecidePolicy reject: %v", c.Name, i, err)
				}
			}
		}
	}
}

func TestTapeTextExact(t *testing.T) {
	if got := TapeToText(Tape{K(5), I(-3), S(""), S("h\U0001F600"), S("A")}); got != "k5 i-3 s s68.1f600 s41" {
		t.Fatal(got)
	}
	x, err := TapeFromText(" k1  i2 ")
	if err != nil || len(x) != 2 || x[0] != K(1) || x[1] != I(2) {
		t.Fatalf("blank fields: %v %v", x, err)
	}
	if x, err := TapeFromText(""); err != nil || x == nil || len(x) != 0 {
		t.Fatalf("empty: %#v %v", x, err)
	}
	if _, err := TapeFromText("s7fffffff"); err != nil {
		t.Fatalf("31-bit-plus value refused: %v", err)
	}
	if _, err := TapeFromText("s80000000"); err == nil {
		t.Fatal("a value beyond 32 bits must be refused")
	}
	if _, err := TapeFromText("k9223372036854775807"); err != nil {
		t.Fatalf("int64 max refused: %v", err)
	}
	if _, err := TapeFromText("k9223372036854775808"); err == nil {
		t.Fatal("int64 overflow accepted")
	}
	for _, bad := range []string{"x1", "kz", "s1g", "iq"} {
		_, err := TapeFromText(bad)
		if err == nil || !strings.Contains(err.Error(), "tape text") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := TapeFromText("x1"); !strings.Contains(err.Error(), "bad token") {
		t.Fatal(err)
	}
}
