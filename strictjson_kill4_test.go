package pca

import "testing"

// numberLexemeError refuses each non-finite spelling on its own.
func TestP2xNumberLexemeNonFinite(t *testing.T) {
	for _, lex := range []string{"Infinity", "-Infinity", "NaN"} {
		if got := numberLexemeError(lex); got != "non-finite number" {
			t.Fatalf("%q: %q", lex, got)
		}
	}
}
