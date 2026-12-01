package pca

import (
	"math"
	"strings"
	"testing"
)

func bindN(f float64) any { return jsNumber(f) }

// bindFixture is a well-formed (open, terms) pair; each case edits one member.
func bindFixture() (open, terms map[string]any) {
	terms = map[string]any{"currency": "USD", "perTransactionCap": bindN(1000), "cumulativeCap": bindN(5000), "merchants": []any{"m1"}}
	open = map[string]any{"constraints": []any{
		map[string]any{"type": "payment.amount_range", "currency": "USD", "max": bindN(1000)},
		map[string]any{"type": "payment.allowed_payees", "allowed": []any{map[string]any{"id": "m1"}}},
		map[string]any{"type": "payment.budget", "currency": "USD", "max": bindN(50)},
	}}
	return
}

func bindConstraint(open map[string]any, typ string) map[string]any {
	for _, c := range open["constraints"].([]any) {
		if m := c.(map[string]any); m["type"] == typ {
			return m
		}
	}
	return nil
}

func TestAp2GtAndHelpers(t *testing.T) {
	inf := math.Inf(1)
	for _, c := range []struct {
		a, b any
		want bool
	}{
		{bindN(5), bindN(5), false}, {bindN(6), bindN(5), true}, {bindN(4), bindN(5), false},
		{"7", bindN(5), true}, {bindN(5), "7", true}, {inf, bindN(5), true}, {bindN(5), inf, false}, {nil, nil, true},
	} {
		if got := ap2Gt(c.a, c.b); got != c.want {
			t.Fatalf("ap2Gt(%v,%v) = %v", c.a, c.b, got)
		}
	}
	if !ap2Includes([]any{"a", "b"}, "b") || ap2Includes([]any{"a"}, "b") || ap2Includes("a", "a") || ap2Includes(nil, nil) {
		t.Fatal("ap2Includes")
	}
	if m, ok := ap2FindType([]any{"x", map[string]any{"type": "a"}, map[string]any{"type": "b", "k": 1}}, "b"); !ok || m["k"] != 1 {
		t.Fatal("ap2FindType")
	}
	if _, ok := ap2FindType([]any{map[string]any{"type": "a"}}, "b"); ok {
		t.Fatal("ap2FindType absent")
	}
	if _, ok := ap2FindType("nope", "b"); ok {
		t.Fatal("ap2FindType non-list")
	}
}

func TestAp2ConstraintsWithinTerms(t *testing.T) {
	check := func(name string, edit func(open, terms map[string]any), want string) {
		t.Helper()
		open, terms := bindFixture()
		edit(open, terms)
		got, err := ap2ConstraintsWithinTerms(open, terms)
		if err != nil || got != want {
			t.Fatalf("%s: %q %v, want %q", name, got, err, want)
		}
	}
	wantErr := func(name string, edit func(open, terms map[string]any), sub string) {
		t.Helper()
		open, terms := bindFixture()
		edit(open, terms)
		got, err := ap2ConstraintsWithinTerms(open, terms)
		if err == nil || got != "" || !strings.Contains(err.Error(), sub) {
			t.Fatalf("%s: %q %v, want error with %q", name, got, err, sub)
		}
	}
	check("baseline", func(o, tm map[string]any) {}, "")
	wantErr("bad per-tx cap", func(o, tm map[string]any) { tm["perTransactionCap"] = bindN(1.5) }, "perTransactionCap")
	wantErr("string per-tx cap", func(o, tm map[string]any) { tm["perTransactionCap"] = "1000" }, "perTransactionCap")
	check("no range", func(o, tm map[string]any) { o["constraints"] = []any{} },
		"open mandate has no amount_range to compare with the PCA per-transaction cap")
	check("range currency", func(o, tm map[string]any) { bindConstraint(o, "payment.amount_range")["currency"] = "EUR" },
		"amount_range currency differs from the PCA terms")
	check("range max over", func(o, tm map[string]any) { bindConstraint(o, "payment.amount_range")["max"] = bindN(1001) },
		"amount_range.max 1001 exceeds the PCA per-transaction cap 1000")
	check("range max below", func(o, tm map[string]any) { bindConstraint(o, "payment.amount_range")["max"] = bindN(999) }, "")
	check("range max not a number", func(o, tm map[string]any) { bindConstraint(o, "payment.amount_range")["max"] = "1" },
		"amount_range.max 1 exceeds the PCA per-transaction cap 1000")
	check("no payees", func(o, tm map[string]any) {
		o["constraints"] = []any{bindConstraint(o, "payment.amount_range")}
	}, "open mandate has no allowed_payees; the PCA allowlist would not be enforced on the AP2 side")
	check("payee outside", func(o, tm map[string]any) {
		bindConstraint(o, "payment.allowed_payees")["allowed"] = []any{map[string]any{"id": "m1"}, map[string]any{"id": "m2"}}
	}, "allowed_payees names a merchant outside the PCA allowlist")
	check("payees all inside", func(o, tm map[string]any) {
		tm["merchants"] = []any{"m1", "m2"}
		bindConstraint(o, "payment.allowed_payees")["allowed"] = []any{map[string]any{"id": "m2"}, map[string]any{"id": "m1"}}
	}, "")
	check("no budget", func(o, tm map[string]any) {
		o["constraints"] = o["constraints"].([]any)[:2]
	}, "open mandate has no budget to compare with the PCA cumulative cap")
	check("budget currency", func(o, tm map[string]any) { bindConstraint(o, "payment.budget")["currency"] = "EUR" },
		"budget exceeds the PCA cumulative cap")
	check("budget over", func(o, tm map[string]any) { bindConstraint(o, "payment.budget")["max"] = bindN(51) },
		"budget exceeds the PCA cumulative cap")
	check("budget at cap", func(o, tm map[string]any) { bindConstraint(o, "payment.budget")["max"] = bindN(50) }, "")
	check("zero-decimal sdk read over", func(o, tm map[string]any) {
		bindConstraint(o, "payment.amount_range")["currency"] = "JPY"
		bindConstraint(o, "payment.budget")["currency"] = "JPY"
		bindConstraint(o, "payment.budget")["max"] = bindN(60)
		tm["currency"] = "JPY"
	}, "budget exceeds the PCA cumulative cap")
	check("three-decimal major read over", func(o, tm map[string]any) {
		bindConstraint(o, "payment.amount_range")["currency"] = "KWD"
		bindConstraint(o, "payment.budget")["currency"] = "KWD"
		bindConstraint(o, "payment.budget")["max"] = bindN(6)
		tm["currency"] = "KWD"
	}, "budget exceeds the PCA cumulative cap")
	wantErr("bad budget max", func(o, tm map[string]any) { bindConstraint(o, "payment.budget")["max"] = bindN(-1) }, "budget.max")
	wantErr("bad cumulative cap", func(o, tm map[string]any) { tm["cumulativeCap"] = bindN(0.5) }, "cumulativeCap")

	occ := func(n any) func(o, tm map[string]any) {
		return func(o, tm map[string]any) {
			tm["maxTransactionsPerPeriod"] = bindN(3)
			rec := map[string]any{"type": "payment.agent_recurrence"}
			if n != nil {
				rec["max_occurrences"] = n
			}
			o["constraints"] = append(o["constraints"].([]any), rec)
		}
	}
	const occMsg = "max_occurrences is missing or exceeds the PCA transaction limit"
	check("occurrences equal", occ(bindN(3)), "")
	check("occurrences under", occ(bindN(2)), "")
	check("occurrences over", occ(bindN(4)), occMsg)
	check("occurrences absent", occ(nil), occMsg)
	check("no recurrence", func(o, tm map[string]any) { tm["maxTransactionsPerPeriod"] = bindN(3) }, occMsg)

	period := func(exp any) func(o, tm map[string]any) {
		return func(o, tm map[string]any) {
			tm["periodEnd"] = bindN(2000999)
			if exp != nil {
				o["exp"] = exp
			}
		}
	}
	const perMsg = "open mandate outlives the PCA period"
	check("exp at period end", period(bindN(2000)), "")
	check("exp before period end", period(bindN(1999)), "")
	check("exp after period end", period(bindN(2001)), perMsg)
	check("exp absent", period(nil), perMsg)
}
