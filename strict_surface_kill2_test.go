package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestKill2JwsSegmentsReasons(t *testing.T) {
	reason := func(p, s any, max int) string {
		_, err := AssertCanonicalJwsSegments(p, s, max)
		var ce *CanonicalJwsError
		if !errors.As(err, &ce) {
			t.Fatalf("want a CanonicalJwsError, got %v", err)
		}
		return ce.Reason
	}
	if r := reason(1, "x", 0); r != "not-a-string" {
		t.Fatalf("non-string protected: %s", r)
	}
	if r := reason("x", nil, 0); r != "not-a-string" {
		t.Fatalf("non-string signature: %s", r)
	}
	if r := reason(nil, nil, 0); r != "not-a-string" {
		t.Fatalf("both non-string: %s", r)
	}
	if r := reason(strings.Repeat("a", 6), strings.Repeat("b", 5), 10); r != "too-long" {
		t.Fatalf("over the cap: %s", r)
	}
	if r := reason("", "", 0); r != "empty-segment" {
		t.Fatalf("empty: %s", r)
	}
}
