package pca

import (
	"strings"
	"testing"
)

func TestP2xShadowEntryMustBeAString(t *testing.T) {
	if e := grantsShadowError(map[string]any{"shadow": []any{5.0}}); e != "bad shadow" {
		t.Fatalf("a non-string entry: %q", e)
	}
}

func TestP2xVerifyBundleFullShadowGate(t *testing.T) {
	// A well-formed bundle with a bad shadow is refused for the shadow.
	b := g13k3Bundle()
	b["shadow"] = []any{}
	if v := VerifyBundleFull(b, BundleVerifyOptions{}); v.Code != "malformed" || v.Reason != "bad shadow" {
		t.Fatalf("bad shadow: %+v", v)
	}
	// A well-formed bundle with a good shadow goes on to the signature checks.
	b = g13k3Bundle()
	b["shadow"] = []any{"d1"}
	if v := VerifyBundleFull(b, BundleVerifyOptions{}); v.Code != "malformed" || v.Reason != "bad sigs or threshold" {
		t.Fatalf("good shadow: %+v", v)
	}
	// A bundle with a shape error reports that error, not the shadow's.
	b = g13k3Bundle()
	b["kind"] = "other"
	b["shadow"] = []any{}
	if v := VerifyBundleFull(b, BundleVerifyOptions{}); v.Code != "malformed" || v.Reason != "not a policy bundle" {
		t.Fatalf("shape error first: %+v", v)
	}
}

func TestP2xMerkleProofRefusesAnUncanonicalLeaf(t *testing.T) {
	if p, err := GrantsMerkleProof([]string{"ok", "\xed\xa0\x80"}, 0); err == nil || p != nil {
		t.Fatalf("got %v %v", p, err)
	}
}

func TestP2xDecisionLogMaskFailureAndProofFailure(t *testing.T) {
	l := NewDecisionLog(grantsKP("p2x-log"), []string{"pii"})
	bad := map[string]any{"decision": "allow", "detail": map[string]any{"k": "\xed\xa0\x80"}, "classes": map[string]any{"k": "pii"}}
	if rec, err := l.Append(bad); err == nil || rec != nil {
		t.Fatalf("a mask that cannot be committed: %v %v", rec, err)
	}
	if l.Size() != 0 {
		t.Fatalf("nothing was recorded: %d", l.Size())
	}
	if _, err := l.Append(map[string]any{"decision": "allow"}); err != nil {
		t.Fatal(err)
	}
	l.recs[0]["bad"] = "\xed\xa0\x80"
	if p, err := l.Proof(0); err == nil || p != nil || err.Error() != "recordCommit: not canonicalizable" {
		t.Fatalf("proof over a bad record: %v %v", p, err)
	}
}

func TestP2xDecisionLogSliceClampsTheEnd(t *testing.T) {
	l := NewDecisionLog(grantsKP("p2x-slice"), nil)
	for i := 0; i < 3; i++ {
		if _, err := l.Append(map[string]any{"decision": "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := l.Slice(0, 100); len(got) != 3 {
		t.Fatalf("end past the log: %d", len(got))
	}
	if got := l.Slice(1, 100); len(got) != 2 {
		t.Fatalf("start inside, end past: %d", len(got))
	}
}

func TestP2xNextBatchOfAnEmptyLogFails(t *testing.T) {
	l := NewDecisionLog(grantsKP("p2x-empty"), nil)
	if b, err := NextBatch(l, 0, 1, jsNumber(1)); err == nil || b != nil {
		t.Fatalf("an empty log has no head to sign: %v %v", b, err)
	}
}

func TestP2xAuditReplayKeepsGoingPastARecordWithoutADigest(t *testing.T) {
	cases := []map[string]any{{"action_digest": "d", "input": 1.0}}
	records := []map[string]any{{"decision": "allow"}, {"action_digest": "d", "decision": "allow"}}
	out := AuditReplay(records, cases, func(any, any) any { return "deny" })
	if len(out) != 1 || out[0]["action_digest"] != "d" {
		t.Fatalf("got %v", out)
	}
}

func TestP2xSignFreshAtScopeLengthAndUncanonicalDigest(t *testing.T) {
	kp := grantsKP("p2x-fresh")
	state := func(d string) map[string]any {
		return map[string]any{"revocation_epoch": jsNumber(0), "ledger_tree_size": jsNumber(0), "budget_version": jsNumber(0),
			"policy_revision": jsNumber(1), "policy_digest": d}
	}
	if _, err := grantsSignFreshAt(kp, strings.Repeat("s", 256), state("pd"), jsNumber(5)); err != nil {
		t.Fatalf("a 256 character scope: %v", err)
	}
	if _, err := grantsSignFreshAt(kp, strings.Repeat("s", 257), state("pd"), jsNumber(5)); err == nil {
		t.Fatal("a 257 character scope was accepted")
	}
	tok, err := grantsSignFreshAt(kp, "scope", state("\xed\xa0\x80"), jsNumber(5))
	if err == nil || tok != nil || err.Error() == "signFreshAt: a malformed state" {
		t.Fatalf("a digest outside the strict profile fails to sign: %v %v", tok, err)
	}
}

func TestP2xFreshAtCheckRefusesAnotherScope(t *testing.T) {
	kp := grantsKP("p2x-scope")
	init := func() map[string]any {
		return map[string]any{"revocation_epoch": jsNumber(0), "ledger_tree_size": jsNumber(0), "budget_version": jsNumber(0),
			"policy_revision": jsNumber(1), "policy_digest": "pd"}
	}
	a := NewFreshAtIssuer(kp, "scope-a", init())
	b := NewFreshAtIssuer(kp, "scope-b", init())
	tok, err := b.Advance(map[string]any{}, jsNumber(100))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Check(tok, jsNumber(100), nil); got["decision"] != "deny" || got["code"] != "wrong_scope" {
		t.Fatalf("got %v", got)
	}
}
