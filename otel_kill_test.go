package pca

import (
	"math"
	"testing"
)

// A negative zero status is reported as 0 (JSON has no negative zero).
func TestOtelSpanAttributesNegativeZeroIsZero(t *testing.T) {
	attrs := OtelPcaSpanAttributes(map[string]any{"ok": true, "status": math.Copysign(0, -1)}, nil)
	if got := attrs["pca.status"]; got != jsNumber(0) {
		t.Fatalf("pca.status = %v, want 0", got)
	}
}
