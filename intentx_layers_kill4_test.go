package pca

import "testing"

func TestP8xSignLayerApprovalRefusesAnIncompleteStatement(t *testing.T) {
	seed, _ := ixKillKey(1)
	st := ixKillStatement()
	delete(st, "prev")
	_, err := ixTry(func() any { return ixSignLayerApproval(st, seed) })
	if err == nil || err.Error() != "approval statement is not canonicalizable" {
		t.Fatalf("got %v", err)
	}
}

// An expected statement without a member and an approval without it are for the same statement: the approval then fails on its
// signature (no message can be built without every member), not on a statement mismatch.
func TestP8xQuorumApprovalMissingTheSameMemberIsNotAMismatch(t *testing.T) {
	seed, pub := ixKillKey(1)
	a := ixSignLayerApproval(ixKillStatement(), seed)
	delete(a, "prev")
	expected := ixKillStatement()
	delete(expected, "prev")
	res := ixVerifyQuorumApprovals([]any{a}, []any{pub}, map[string]any{"kind": "unanimity"}, expected)
	ign, _ := res["ignored"].([]any)
	if len(ign) != 1 {
		t.Fatalf("ignored: %v", res["ignored"])
	}
	e, _ := ign[0].(map[string]any)
	if e["reason"] != "bad signature" {
		t.Fatalf("entry: %v", e)
	}
}
