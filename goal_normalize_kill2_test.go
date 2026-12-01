package pca

import "testing"

func TestN3xGoalJqHighSurrogateBeforeNonLowSurrogate(t *testing.T) {
	// U+E000 is the first code unit above the low-surrogate range: it does not pair with the lone high surrogate before it
	if got, want := goalJq("\xed\xa0\xbd\uE000"), "\"\\ud83d\uE000\""; got != want {
		t.Fatalf("%q want %q", got, want)
	}
}
