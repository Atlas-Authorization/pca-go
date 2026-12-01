package pca

import (
	"reflect"
	"testing"
)

func TestK7xGrantsEq(t *testing.T) {
	for _, c := range []struct {
		a, b any
		want bool
	}{
		{nil, nil, true}, {nil, "x", false},
		{"a", "a", true}, {"a", "b", false}, {"a", 1.0, false},
		{true, true, true}, {true, false, false}, {true, "true", false},
		{map[string]any{}, map[string]any{}, false}, {[]any{}, []any{}, false},
		{1.0, 1.0, true}, {1.0, 2.0, false},
	} {
		if got := grantsEq(c.a, c.b); got != c.want {
			t.Errorf("grantsEq(%#v, %#v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestK7xGrantsEntriesOfAnArray(t *testing.T) {
	got := grantsEntries([]any{"a", "b"})
	want := []grantsKV{{"0", "a"}, {"1", "b"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestK7xGrantsShadowErrorNeedsAnObject(t *testing.T) {
	if e := grantsShadowError("not an object"); e != "" {
		t.Fatalf("a non-object has no shadow error: %q", e)
	}
	if e := grantsShadowError(map[string]any{}); e != "" {
		t.Fatalf("no shadow member: %q", e)
	}
}

func TestK7xNextBatchSizeAtTheSafeIntegerLimit(t *testing.T) {
	l := NewDecisionLog(grantsKP("k7x-log"), nil)
	if _, err := l.Append(map[string]any{"decision": "allow"}); err != nil {
		t.Fatal(err)
	}
	b, err := NextBatch(l, 0, maxSafeInt, jsNumber(1))
	if err != nil {
		t.Fatalf("a size at the safe-integer limit: %v", err)
	}
	if recs, _ := b["records"].([]any); len(recs) != 1 {
		t.Fatalf("records: %v", recs)
	}
	if _, err := NextBatch(l, 0, maxSafeInt+1, jsNumber(1)); err == nil {
		t.Fatal("a size past the limit was accepted")
	}
}

func TestK7xFreshAtCheckCounters(t *testing.T) {
	kp := grantsKP("k7x-fresh")
	init := func() map[string]any {
		return map[string]any{"revocation_epoch": jsNumber(0), "ledger_tree_size": jsNumber(0), "budget_version": jsNumber(0),
			"policy_revision": jsNumber(1), "policy_digest": "pd"}
	}
	a := NewFreshAtIssuer(kp, "scope", init())
	b := NewFreshAtIssuer(kp, "scope", init())
	tok, err := a.Advance(map[string]any{}, jsNumber(100))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Check(tok, jsNumber(100), nil); got["decision"] != "ok" {
		t.Fatalf("a token at the issuer's own state is fresh: %v", got)
	}
	ahead, err := b.Advance(map[string]any{"ledger_tree_size": jsNumber(5)}, jsNumber(100))
	if err != nil {
		t.Fatal(err)
	}
	got := a.Check(ahead, jsNumber(100), nil)
	if got["decision"] != "escalate" || got["code"] != "stale_state" || !reflect.DeepEqual(got["behind"], []any{"ledger_tree_size"}) {
		t.Fatalf("a token ahead of the issuer's state is an escalation: %v", got)
	}
}
