package pca

import "testing"

func TestN4xStatementOfKeepsAbsentMembersAbsent(t *testing.T) {
	s := ixStatementOf(map[string]any{"layer": "L", "session": "s", "seq": 1.0})
	for _, k := range []string{"map_digest", "prev"} {
		if _, has := s[k]; has {
			t.Fatalf("%s must stay absent: %v", k, s)
		}
	}
	if s["layer"] != "L" || s["kind"] != "pca-intent-layer-approval" {
		t.Fatalf("got %v", s)
	}
}

func TestN4xApprovalMessageNeedsEveryMember(t *testing.T) {
	st := ixKillStatement()
	if _, ok := ixApprovalMessage(st); !ok {
		t.Fatal("a complete statement has a message")
	}
	delete(st, "prev")
	if b, ok := ixApprovalMessage(st); ok || b != nil {
		t.Fatalf("a statement missing prev has none: %v %v", b, ok)
	}
}

func TestN4xOwnerRiskSkipsUnknownVerbsAndContinues(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "a", "weight": 2.0, "reversibility": "reversible", "dims": []any{}}}}
	cells := []any{map[string]any{"verb": "zzz", "cell": []any{}}, map[string]any{"verb": "a", "cell": []any{}}}
	got := ixOwnerRisk(omega, cells, func(vs, o map[string]any) float64 { return 0 })
	if got != 2 {
		t.Fatalf("risk = %v, want 2", got)
	}
}

func TestN4xCellKeyOfUsesEncodedCellForKnownVerb(t *testing.T) {
	dim := func(p string) any {
		return map[string]any{"path": p, "kind": "cat", "values": []any{map[string]any{"kind": "exact", "value": "p"}, map[string]any{"kind": "exact", "value": "q"}}}
	}
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "a", "dims": []any{dim("x"), dim("y")}}}}
	if got := ixCellKeyOf(omega, map[string]any{"verb": "a", "cell": []any{1.0, 1.0}}); got != "a|3" {
		t.Fatalf("known verb: %q", got)
	}
	if got := ixCellKeyOf(omega, map[string]any{"verb": "b", "cell": []any{1.0, 1.0}}); got != "b|1,1" {
		t.Fatalf("unknown verb: %q", got)
	}
}
