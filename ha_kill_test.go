package pca

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func haKillG(id string, healthy any, lastSeen, weight float64) map[string]any {
	g := map[string]any{"healthy": healthy, "lastSeen": jsNumber(lastSeen)}
	if id != "" {
		g["id"] = id
	}
	if weight != 0 {
		g["weight"] = jsNumber(weight)
	}
	return g
}

func haKillSet(q float64, gs ...any) map[string]any {
	return map[string]any{"guardians": gs, "quorum": jsNumber(q)}
}

func haKillIDs(l []any) string {
	var out []string
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	return strings.Join(out, ",")
}

func TestHaKillLiveGuardians(t *testing.T) {
	live := func(set any, now float64, opts map[string]any) string {
		var ids []string
		for _, g := range LiveGuardians(set, now, opts) {
			ids = append(ids, g.(map[string]any)["id"].(string))
		}
		return strings.Join(ids, ",")
	}
	set := haKillSet(1,
		haKillG("fresh", true, 99990, 0), haKillG("edge", true, 70000, 0), haKillG("stale", true, 69999, 0), haKillG("future", true, 100001, 0),
		haKillG("now", true, 100000, 0), haKillG("down", false, 99990, 0), haKillG("str", "true", 99990, 0),
		map[string]any{"id": "nolast", "healthy": true}, map[string]any{"id": "nan", "healthy": true, "lastSeen": math.NaN()})
	if got := live(set, 100000, nil); got != "fresh,edge,now" {
		t.Fatalf("default window: %q", got)
	}
	if got := live(set, 100000, map[string]any{"staleMs": jsNumber(10)}); got != "fresh,now" {
		t.Fatalf("custom window: %q", got)
	}
	if got := live(set, 100000, map[string]any{"staleMs": jsNumber(0)}); got != "now" {
		t.Fatalf("zero window: %q", got)
	}
	if got := live(set, 100000, map[string]any{"staleMs": nil}); got != "fresh,edge,now" {
		t.Fatalf("a null window is the default: %q", got)
	}
	one := haKillSet(1, haKillG("a", true, 2000, 0))
	for name, c := range map[string]struct {
		now  float64
		opts map[string]any
	}{
		"nan now": {math.NaN(), nil}, "inf now": {math.Inf(1), nil}, "neg inf now": {math.Inf(-1), nil},
		"nan window": {2000, map[string]any{"staleMs": math.NaN()}}, "inf window": {2000, map[string]any{"staleMs": math.Inf(1)}},
		"negative window": {2000, map[string]any{"staleMs": jsNumber(-1)}},
	} {
		if got := live(one, c.now, c.opts); got != "" {
			t.Fatalf("%s: %q", name, got)
		}
	}
	if live(one, 2000, nil) != "a" {
		t.Fatal("control")
	}
	for name, s := range map[string]any{"nil": nil, "string": "x", "no guardians": map[string]any{}, "not a list": map[string]any{"guardians": "x"},
		"a non-object member": map[string]any{"guardians": []any{haKillG("a", true, 2000, 0), "x"}}} {
		if got := LiveGuardians(s, 2000, nil); got == nil || len(got) != 0 {
			t.Fatalf("%s: %v", name, got)
		}
	}
}

func TestHaKillOrderingAndSelection(t *testing.T) {
	a, b, c := haKillG("a", true, 1000, 1), haKillG("b", true, 1000, 5), haKillG("c", true, 1000, 5)
	set := haKillSet(2, a, b, c)
	got, err := SelectSigners(set, 1000, nil)
	if err != nil || haKillIDs(got) != "b,c" {
		t.Fatalf("%v %v", got, err)
	}
	// freshest wins among equal weights, down to fractions of a millisecond
	x, y := haKillG("x", true, 1000, 0), haKillG("y", true, 1000.5, 0)
	for _, set := range []map[string]any{haKillSet(1, x, y), haKillSet(1, y, x)} {
		if got, _ := SelectSigners(set, 1001, nil); haKillIDs(got) != "y" {
			t.Fatalf("freshest: %v", got)
		}
	}
	// a non-finite weight counts as 0
	inf := haKillG("inf", true, 1000, 0)
	inf["weight"] = math.Inf(1)
	nan := haKillG("nan", true, 1000, 0)
	nan["weight"] = math.NaN()
	one := haKillG("one", true, 1000, 1)
	for _, s := range []map[string]any{haKillSet(1, inf, one), haKillSet(1, one, inf), haKillSet(1, nan, one)} {
		if got, _ := SelectSigners(s, 1000, nil); haKillIDs(got) != "one" {
			t.Fatalf("non-finite weight: %v", got)
		}
	}
	// id order (collation, not code points)
	p, q := haKillG("b", true, 1000, 0), haKillG("a", true, 1000, 0)
	if got, _ := SelectSigners(haKillSet(1, p, q), 1000, nil); haKillIDs(got) != "a" {
		t.Fatalf("ids: %v", got)
	}
	// equal guardians keep their input order (stable)
	t1, t2 := haKillG("same", true, 1000, 0), haKillG("same", true, 1000, 0)
	t1["tag"], t2["tag"] = "first", "second"
	ord, err := haOrdered([]any{t1, t2})
	if err != nil || ord[0].(map[string]any)["tag"] != "first" || ord[1].(map[string]any)["tag"] != "second" {
		t.Fatalf("%v %v", ord, err)
	}
	// below quorum, malformed quorum, null set
	if got, err := SelectSigners(haKillSet(3, a, b), 1000, nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("below quorum: %v %v", got, err)
	}
	for _, qv := range []any{jsNumber(1.5), jsNumber(-1), "2", nil} {
		s := haKillSet(1, a, b)
		s["quorum"] = qv
		if got, err := SelectSigners(s, 1000, nil); err != nil || got == nil || len(got) != 0 {
			t.Fatalf("quorum %v: %v %v", qv, got, err)
		}
	}
	if _, err := SelectSigners(nil, 1000, nil); err == nil || !strings.Contains(err.Error(), "reading 'quorum'") {
		t.Fatalf("%v", err)
	}
	// guardians without ids cannot be ordered
	n1, n2 := haKillG("", true, 1000, 0), haKillG("", true, 1000, 0)
	if _, err := SelectSigners(haKillSet(1, n1, n2), 1000, nil); err == nil || !strings.Contains(err.Error(), "localeCompare") {
		t.Fatalf("ids missing: %v", err)
	}
	if _, err := SelectSigners(haKillSet(1, haKillG("a", true, 1000, 0), n2), 1000, nil); err == nil {
		t.Fatalf("one id missing: %v", err)
	}
	if got, err := SelectSigners(haKillSet(0, n1, n2), 1000, nil); err != nil || len(got) != 0 {
		t.Fatalf("quorum 0 asks nobody: %v %v", got, err)
	}
	if _, _, err := FailoverPlan(haKillSet(1, n1, n2), 1000, nil); err == nil {
		t.Fatal("failover over unidentifiable guardians")
	}
}

func TestHaKillFailoverAndStatus(t *testing.T) {
	a, b, c := haKillG("a", true, 1000, 1), haKillG("b", true, 1000, 5), haKillG("c", true, 1000, 3)
	p, st, err := FailoverPlan(haKillSet(2, a, b, c), 1000, nil)
	if err != nil || p != "b" || haKillIDs(st) != "c,a" {
		t.Fatalf("%v %v %v", p, st, err)
	}
	p, st, err = FailoverPlan(haKillSet(2), 1000, nil)
	if err != nil || p != nil || st == nil || len(st) != 0 {
		t.Fatalf("none live: %v %v %v", p, st, err)
	}
	s := QuorumStatus(haKillSet(2, a, b, haKillG("d", false, 1000, 0)), 1000, nil)
	if jsF(s["total"]) != 3 || jsF(s["live"]) != 2 || s["available"] != true || s["degraded"] != false {
		t.Fatalf("%v", s)
	}
	s = QuorumStatus(haKillSet(3, a, b, haKillG("d", false, 1000, 0)), 1000, nil)
	if s["available"] != false || s["degraded"] != true {
		t.Fatalf("%v", s)
	}
	if m, err := DegradeMode(s, nil); err != nil || m != "read-only" {
		t.Fatalf("%v %v", m, err)
	}
	if m, _ := DegradeMode(s, map[string]any{"allowReadOnly": false}); m != "halt" {
		t.Fatalf("%v", m)
	}
	if m, _ := DegradeMode(map[string]any{"available": true, "live": jsNumber(0)}, nil); m != "normal" {
		t.Fatal("normal")
	}
	if m, _ := DegradeMode(map[string]any{"available": false, "live": jsNumber(0)}, nil); m != "halt" {
		t.Fatal("no one live")
	}
	if _, err := DegradeMode("x", nil); err == nil {
		t.Fatal("non-object status")
	}
}

func TestHaKillValidateGuardianSet(t *testing.T) {
	g := func(id any) map[string]any { return map[string]any{"id": id} }
	cases := []struct {
		set  any
		want string
	}{
		{"x", "guardian set is not an object"},
		{map[string]any{}, "guardian set is empty"},
		{map[string]any{"guardians": []any{}, "quorum": jsNumber(1)}, "guardian set is empty"},
		{map[string]any{"guardians": []any{g("a")}}, "quorum must be an integer ≥ 1"},
		{map[string]any{"guardians": []any{g("a")}, "quorum": jsNumber(0)}, "quorum must be an integer ≥ 1"},
		{map[string]any{"guardians": []any{g("a")}, "quorum": jsNumber(1.5)}, "quorum must be an integer ≥ 1"},
		{map[string]any{"guardians": []any{g("a")}, "quorum": jsNumber(2)}, "quorum exceeds guardian count"},
		{map[string]any{"guardians": []any{g("a"), g("b")}, "quorum": jsNumber(2)}, ""},
		{map[string]any{"guardians": []any{g("")}, "quorum": jsNumber(1)}, "guardian id must be a non-empty string"},
		{map[string]any{"guardians": []any{g(5.0)}, "quorum": jsNumber(1)}, "guardian id must be a non-empty string"},
		{map[string]any{"guardians": []any{"x"}, "quorum": jsNumber(1)}, "guardian id must be a non-empty string"},
		{map[string]any{"guardians": []any{g("a"), g("a")}, "quorum": jsNumber(1)}, "duplicate guardian ids"},
	}
	for i, c := range cases {
		if got := ValidateGuardianSet(c.set); got != c.want {
			t.Fatalf("case %d: %q want %q", i, got, c.want)
		}
	}
}

func TestHaKillFenceGuardAndStore(t *testing.T) {
	const safe = 9007199254740991.0
	if CreateFenceGuard(safe).Highest() != 9007199254740991 || CreateFenceGuard(safe+2).Highest() != 0 || CreateFenceGuard(5).Highest() != 5 ||
		CreateFenceGuard(0).Highest() != 0 || CreateFenceGuard(-3).Highest() != 0 || CreateFenceGuard(1.5).Highest() != 0 || CreateFenceGuard(math.NaN()).Highest() != 0 {
		t.Fatal("CreateFenceGuard")
	}
	g := CreateFenceGuard(5)
	if g.Admit(4) || !g.Admit(5) || !g.Admit(7) || g.Admit(6) || g.Highest() != 7 || g.Admit(0) || g.Admit(1.5) || g.Admit(math.NaN()) || g.Admit(safe+2) {
		t.Fatal("Admit")
	}
	st := NewKvLeaseStore(CreateMemoryDurableKv(), "", nil)
	now, err := st.Now()
	if err != nil || math.Abs(now-float64(time.Now().UnixMilli())) > 5000 {
		t.Fatalf("the default clock is the wall clock in milliseconds: %v %v", now, err)
	}
}
