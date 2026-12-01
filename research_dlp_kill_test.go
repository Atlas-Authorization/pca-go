package pca

import "testing"

// research_dlp.go: the bare wildcard matches any resource (a non-string one included); specificity ranks exact over prefix over wildcard.
func TestDlpWildcardAndSpecificity(t *testing.T) {
	for _, res := range []any{"x", nil, 5.0} {
		if ok, err := dlpMatches("*", res); !ok || err != nil {
			t.Fatalf("wildcard vs %v: %v %v", res, ok, err)
		}
	}
	if got := dlpSpecificity("*"); got != 0 {
		t.Fatalf("wildcard: %v", got)
	}
	if got := dlpSpecificity("ab*"); got != 2 {
		t.Fatalf("prefix: %v", got)
	}
	if got := dlpSpecificity("ab"); got != 1002 {
		t.Fatalf("exact: %v", got)
	}
}
