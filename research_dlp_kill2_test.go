package pca

import "testing"

func TestM6xDlpMatchesRefusalsReturnFalse(t *testing.T) {
	m, err := dlpMatches(5.0, "x")
	if m || err == nil || err.Error() != "DLP: a class resource must be a string" {
		t.Fatalf("non-string pattern: %v %v", m, err)
	}
	m, err = dlpMatches("a*", 5.0)
	if m || err == nil || err.Error() != "DLP: the resource must be a string" {
		t.Fatalf("non-string resource under a prefix pattern: %v %v", m, err)
	}
}

func TestM6xDlpVerbMatchesRefusesANonListNonString(t *testing.T) {
	m, err := dlpVerbMatches(map[string]any{"verbs": 5.0}, "v")
	if m || err == nil || err.Error() != "DLP: verbs must be a list" {
		t.Fatalf("a number is no verb list: %v %v", m, err)
	}
}

func TestM6xDlpClassForReportsABadVerbList(t *testing.T) {
	c, err := dlpClassFor([]any{map[string]any{"resource": "*", "verbs": 5.0}}, map[string]any{"resource": "r", "verb": "v"})
	if c != nil || err == nil || err.Error() != "DLP: verbs must be a list" {
		t.Fatalf("got %v %v", c, err)
	}
}
