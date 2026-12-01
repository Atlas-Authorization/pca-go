package pca

import "testing"

// intentx_compilers.go ixParseSlotsJSON: numbers are read as exact decimal text (UseNumber), so an out-of-range literal is a
// dropped constraint value, not an unparseable output.
func TestN1xParseSlotsReadsNumbersAsText(t *testing.T) {
	out := ixParseSlotsJSON(`{"verbs":[],"constraints":[{"path":"action.resource","max":1e400}]}`, nil)
	notes, _ := out["notes"].([]any)
	for _, n := range notes {
		if n == "unparseable output" {
			t.Fatalf("notes %v", notes)
		}
	}
}
