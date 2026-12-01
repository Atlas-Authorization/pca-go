package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestKill2SessionWithoutAGoalCommitment(t *testing.T) {
	root := &FacadeAgent{Grant: map[string]any{}}
	s := StartSession(root)
	if s.GoalCommit != "" || SharesGoal(s) {
		t.Fatalf("a root without an envelope has no goal: %q", s.GoalCommit)
	}
	if len(s.Members) != 1 || s.Members[0] != root || s.Root != root {
		t.Fatalf("members: %v", s.Members)
	}
}

func TestKill2AddMemberRefusals(t *testing.T) {
	if _, _, err := AddMember(&Session{}, nil, nil); err == nil || err.Error() != "addMember: a session has no members" {
		t.Fatalf("empty session: %v", err)
	}
	ag, err := TestAgent(TestAgentOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	s := StartSession(ag)
	ns, member, err := AddMember(s, nil, []any{make(chan int)})
	if err == nil || ns != nil || member != nil {
		t.Fatalf("an unusable caveat must fail the hop: %v %v %v", ns, member, err)
	}
	if len(s.Members) != 1 {
		t.Fatalf("the session grew: %d", len(s.Members))
	}
}

func TestKill2SessionConsoleKeepsOnlyItsAgents(t *testing.T) {
	ag, err := TestAgent(TestAgentOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	s := StartSession(ag)
	view, err := SessionConsole(s, []any{
		map[string]any{"agent": ag.Holder.Public, "at": 5.0, "outcome": "auto"},
		map[string]any{"agent": "someone-else", "at": 6.0, "outcome": "auto"},
		"not an event",
	})
	if err != nil {
		t.Fatal(err)
	}
	agents, _ := view["agents"].([]any)
	if len(agents) != 1 || agents[0].(map[string]any)["agent"] != ag.Holder.Public {
		t.Fatalf("agents: %v", view["agents"])
	}
	totals := view["totals"].(map[string]any)
	if fmt.Sprint(totals["actions"]) != "1" || fmt.Sprint(totals["autos"]) != "1" {
		t.Fatalf("totals: %v", totals)
	}
	if _, err := SessionConsole(s, []any{nil}); err == nil || !strings.Contains(err.Error(), "must not be null") {
		t.Fatalf("null event: %v", err)
	}
}
