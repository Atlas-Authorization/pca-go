package pca

import (
	"errors"
	"testing"
)

// Without a span there is nothing to record on, so the scrubber is never run for a failing guard.
func TestN5xOtelErrorPathWithoutSpanSkipsRedact(t *testing.T) {
	calls := 0
	g := OtelInstrumentGuard(func(any) (any, error) { return nil, errors.New("boom") }, OtelOptions{Redact: func(s string) string { calls++; return s }})
	if _, err := g(nil); err == nil || err.Error() != "boom" {
		t.Fatalf("the guard's error passes through: %v", err)
	}
	if calls != 0 {
		t.Fatalf("redact ran %d times with no span", calls)
	}
}
