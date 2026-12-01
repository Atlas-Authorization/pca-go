//go:build pcagoalkernel

package pca

import (
	"testing"

	"github.com/Atlas-Authorization/pca-go/goalkernel"
)

func gckOntology() map[string]any {
	return map[string]any{"verbs": []any{
		map[string]any{"verb": "v", "cls": "read", "params": []any{}},
		map[string]any{"verb": "w", "cls": "read", "params": []any{}},
	}, "rels": []any{}}
}

func gckGoal(verb string) map[string]any {
	g := goalCardKillGoal(jnum(0), []any{})
	g["grants"] = []any{map[string]any{"gid": "g1", "verb": verb, "res": map[string]any{"k": "any", "reason": "r"}, "cond": map[string]any{"k": "true"}}}
	g["wildcardAck"] = []any{"g1"}
	return g
}

func TestGoalKernelKillMustPanicsOnAKernelError(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a rejected tape must panic through goalMust")
		}
	}()
	goalMust(goalkernel.Typecheck(goalkernel.Tape{}, goalkernel.Tape{}))
}

func TestGoalKernelKillCompileAcceptsAndRejects(t *testing.T) {
	ok := goalCompileGoal(gckGoal("v"), gckOntology())
	if ok["ok"] != true || ok["policy"] == nil {
		t.Fatalf("a well-typed goal compiles: %v", ok)
	}
	bad := goalCompileGoal(gckGoal("nope"), gckOntology())
	rs, _ := bad["reasons"].([]any)
	if bad["ok"] != false || len(rs) == 0 {
		t.Fatalf("a grant on an unknown verb is escalated with reasons: %v", bad)
	}
}

func TestGoalKernelKillDecidePolicyWitness(t *testing.T) {
	allow := goalDecidePolicy(gckGoal("v"), gckOntology(), goalMkAct("v", "r1", nil, nil), goalFreshHist())
	w, _ := allow["witness"].(map[string]any)
	if allow["ok"] != true || allow["decision"] != "allow" || w == nil || w["gid"] != "g1" {
		t.Fatalf("an action the grant covers is allowed with its witness: %v", allow)
	}
	other := goalDecidePolicy(gckGoal("v"), gckOntology(), goalMkAct("w", "r1", nil, nil), goalFreshHist())
	if other["ok"] != true || other["decision"] == "allow" || other["witness"] != nil {
		t.Fatalf("an uncovered action carries no witness: %v", other)
	}
	bad := goalDecidePolicy(gckGoal("nope"), gckOntology(), goalMkAct("v", "r1", nil, nil), goalFreshHist())
	if bad["ok"] != false {
		t.Fatalf("an ill-typed goal is not decided: %v", bad)
	}
}
