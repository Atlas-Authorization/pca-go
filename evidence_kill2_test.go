package pca

import (
	"math"
	"strings"
	"testing"
)

// A value with no canonical encoding is a thrown error, not an empty hash.
func TestN5yEvidHashRaisesOnUnhashableValue(t *testing.T) {
	m := evidPanicMsg(func() { evidHash(math.NaN()) })
	if m == "" || m == "other panic" {
		t.Fatalf("message %q", m)
	}
}

// A null effect cannot be put in commitments-only form: it has no members to open.
func TestN5yCommitmentFormRejectsNullEffect(t *testing.T) {
	b := map[string]any{
		"statement": map[string]any{"commit": "c"},
		"effects":   []any{nil},
	}
	for _, k := range []string{"maps", "answers", "canary_labels", "deltas", "pcactns", "verdicts", "revocation_epochs", "anchors"} {
		b[k] = []any{}
	}
	_, err := EvidenceCommitmentForm(b)
	if err == nil || !strings.Contains(err.Error(), "Cannot destructure a null or undefined value") {
		t.Fatalf("err = %v", err)
	}
}
