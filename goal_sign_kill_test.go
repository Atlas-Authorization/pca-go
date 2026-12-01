package pca

import "testing"

func gskPanics(f func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	f()
	return
}

func TestGoalKpRefusesBadSeeds(t *testing.T) {
	if !gskPanics(func() { goalKp("not a seed") }) {
		t.Error("a malformed base64url seed was accepted")
	}
	if !gskPanics(func() { goalKp([]byte{1, 2, 3}) }) {
		t.Error("a short byte seed was accepted")
	}
}

func TestGoalSuiteOfPairForms(t *testing.T) {
	if gskPanics(func() {
		if goalSuiteOf([]any{nil, nil}) != nil || goalSuiteOf([]any{"", nil}) != nil {
			t.Error("an empty pair is the default suite")
		}
	}) {
		t.Error("an empty pair was refused")
	}
	if s := goalSuiteOf([]any{"ml-dsa-65", nil}); s == nil || s.Alg != "ml-dsa-65" || s.Pq != nil {
		t.Errorf("alg only: %+v", s)
	}
	if !gskPanics(func() { goalSuiteOf([]any{5, nil}) }) {
		t.Error("a non-string alg was accepted")
	}
	if !gskPanics(func() { goalSuiteOf([]any{nil, 5}) }) {
		t.Error("a non-PqKeyPair key was accepted")
	}
}
