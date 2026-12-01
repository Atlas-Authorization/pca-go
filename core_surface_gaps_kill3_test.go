package pca

import "testing"

// A workflow is valid from its issued_at (inclusive) up to its expires_at (exclusive).
func TestM3xWorkflowCommitmentWindowBoundaries(t *testing.T) {
	pr := newKey(t)
	sw := g09wSign(t, pr, g09wBody(pr.id, []any{g09wStep("a")}, []any{}))
	for _, c := range []struct {
		now  int64
		want string
	}{{999, "not_yet"}, {1000, ""}, {1999, ""}, {2000, "expired"}} {
		if got := WorkflowCommitmentError(sw, pr.id, jnum(c.now)); got != c.want {
			t.Errorf("now %d: %q, want %q", c.now, got, c.want)
		}
	}
}
