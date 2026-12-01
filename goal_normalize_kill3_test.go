package pca

import "testing"

func TestM5xGoalJqSurrogatePairEdges(t *testing.T) {
	// U+10000 is the pair D800 DC00: both ends of the pairing ranges.
	if got, want := goalJq("\U00010000"), "\"\U00010000\""; got != want {
		t.Fatalf("%q want %q", got, want)
	}
	// A high surrogate that ends the string has no partner and is escaped.
	if got, want := goalJq("a\xed\xa0\xbd"), "\"a\\ud83d\""; got != want {
		t.Fatalf("%q want %q", got, want)
	}
}
