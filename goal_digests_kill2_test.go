package pca

import "testing"

func n3xPanics(f func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	f()
	return false
}

func TestN3xGoalModelSetDigestRejectsNonStringId(t *testing.T) {
	if !n3xPanics(func() { goalModelSetDigest([]any{"a", 7}) }) {
		t.Fatal("a non-string model id must fail")
	}
}
