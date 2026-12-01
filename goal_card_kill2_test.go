package pca

import (
	"strings"
	"testing"
)

func TestN7xGoalCardMissingPrincipalIsUndefined(t *testing.T) {
	g := goalCardKillGoal(jnum(0), []any{})
	delete(g, "principal")
	ls := goalCardKillLines(t, g)
	if !strings.Contains(ls[0], "for principal undefined;") {
		t.Fatalf("header: %q", ls[0])
	}
}
