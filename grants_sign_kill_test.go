package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestGrantsCloneCopiesArrays(t *testing.T) {
	src := []any{"a", map[string]any{"k": "v"}}
	c := grantsClone(src).([]any)
	c[0] = "z"
	c[1].(map[string]any)["k"] = "w"
	if src[0] != "a" || src[1].(map[string]any)["k"] != "v" {
		t.Fatalf("the clone shares storage with the source: %v", src)
	}
}

func TestGrantsEntriesOfAString(t *testing.T) {
	es := grantsEntries("ab")
	if len(es) != 2 || es[0] != (grantsKV{"0", "a"}) || es[1] != (grantsKV{"1", "b"}) {
		t.Fatalf("got %v", es)
	}
}

func TestGrantsGetMissing(t *testing.T) {
	if v, ok := grantsGet([]any{1.0}, "5"); ok || v != nil {
		t.Errorf("array miss: %v %v", v, ok)
	}
	if v, ok := grantsGet(map[string]any{"a": 1.0}, "b"); ok || v != nil {
		t.Errorf("object miss: %v %v", v, ok)
	}
	if _, ok := grantsGet("str", "0"); ok {
		t.Error("a string has no members")
	}
}

func TestGrantsShadowErrorLengths(t *testing.T) {
	ok := map[string]any{"shadow": []any{"a", strings.Repeat("x", 128)}}
	if e := grantsShadowError(ok); e != "" {
		t.Errorf("valid shadow: %q", e)
	}
	if e := grantsShadowError(map[string]any{"shadow": []any{strings.Repeat("x", 129)}}); e != "bad shadow" {
		t.Errorf("129 chars: %q", e)
	}
	if e := grantsShadowError(map[string]any{"shadow": []any{"a", "a"}}); e != "bad shadow" {
		t.Errorf("duplicates: %q", e)
	}
}

func TestDecisionLogFailsOnAnUncanonicalRecord(t *testing.T) {
	kp := grantsKP("log")
	l := NewDecisionLog(kp, nil)
	if _, err := l.Head(jsNumber(1)); err == nil {
		t.Fatal("the head of an empty log was signed")
	}
	if _, err := l.Append(map[string]any{"decision": "allow"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Head(jsNumber(1)); err != nil {
		t.Fatalf("head: %v", err)
	}
	l.recs[0]["bad"] = "\xed\xa0\x80"
	if _, err := l.Append(map[string]any{"decision": "allow"}); err == nil || err.Error() != "recordCommit: not canonicalizable" {
		t.Errorf("append over a bad predecessor: %v", err)
	}
	if _, err := l.Head(jsNumber(1)); err == nil || err.Error() != "recordCommit: not canonicalizable" {
		t.Errorf("head: %v", err)
	}
}

func TestDecisionLogSliceAndBatch(t *testing.T) {
	l := NewDecisionLog(grantsKP("log"), nil)
	for i := 0; i < 3; i++ {
		if _, err := l.Append(map[string]any{"decision": "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := l.Slice(2, 1); len(got) != 0 {
		t.Errorf("inverted range: %v", got)
	}
	if got := l.Slice(1, 2); len(got) != 1 {
		t.Errorf("one record: %v", got)
	}
	b, err := NextBatch(l, maxSafeInt, 1, jsNumber(1))
	if err != nil {
		t.Fatalf("cursor at the safe-integer limit: %v", err)
	}
	if recs, _ := b["records"].([]any); len(recs) != 0 {
		t.Errorf("records past the end: %v", recs)
	}
	if _, err := NextBatch(l, maxSafeInt+1, 1, jsNumber(1)); err == nil {
		t.Error("cursor past the safe-integer limit accepted")
	}
}

func TestGrantsSemanticDiffRanksEscalateAboveDeny(t *testing.T) {
	cases := []map[string]any{{"action_digest": "d", "input": 1.0}}
	out := SemanticDiff(cases, func(any) any { return "deny" }, func(any) any { return "escalate" })
	if len(out) != 1 || out[0]["direction"] != "widened" {
		t.Errorf("deny to escalate: %v", out)
	}
	out = SemanticDiff(cases, func(any) any { return "allow" }, func(any) any { return "escalate" })
	if len(out) != 1 || out[0]["direction"] != "tightened" {
		t.Errorf("allow to escalate: %v", out)
	}
}

func TestGrantsAuditReplaySkipsRecordsWithoutADigest(t *testing.T) {
	cases := []map[string]any{{"action_digest": "", "input": 1.0}}
	records := []map[string]any{{"decision": "allow"}}
	out := AuditReplay(records, cases, func(any, any) any { return "deny" })
	if len(out) != 0 {
		t.Errorf("got %v", out)
	}
}

func TestFreshAtIssuerPolicyFork(t *testing.T) {
	kp := grantsKP("fork")
	init := func(rev float64, digest string) map[string]any {
		return map[string]any{"revocation_epoch": jsNumber(0), "ledger_tree_size": jsNumber(0), "budget_version": jsNumber(0),
			"policy_revision": jsNumber(rev), "policy_digest": digest}
	}
	a := NewFreshAtIssuer(kp, "scope", init(1, "pd-a"))
	b := NewFreshAtIssuer(kp, "scope", init(1, "pd-b"))
	tok, err := b.Advance(map[string]any{}, jsNumber(100))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Check(tok, jsNumber(100), nil); got["decision"] != "deny" || got["code"] != "policy_fork" {
		t.Errorf("same revision, different digest: %v", got)
	}
	c := NewFreshAtIssuer(kp, "scope", init(2, "pd-b"))
	tok, err = c.Advance(map[string]any{}, jsNumber(100))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Check(tok, jsNumber(100), nil); got["code"] == "policy_fork" {
		t.Errorf("different revisions are not a fork: %v", fmt.Sprint(got))
	}
}
