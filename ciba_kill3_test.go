package pca

import (
	"math"
	"strings"
	"testing"
)

// ciba.go cibaAsRec: a time or interval that is not a finite number is a malformed record.
func TestK6xCibaAsRecNonFiniteNumbers(t *testing.T) {
	for _, k := range []string{"createdAt", "expiresAt", "interval"} {
		for _, bad := range []any{math.NaN(), math.Inf(1), math.Inf(-1), "5", nil} {
			m := l7xRecMap("x")
			m[k] = bad
			if _, err := cibaAsRec(m); err == nil {
				t.Errorf("%s = %v must be refused", k, bad)
			}
		}
	}
}

// ciba.go cibaCompactBindingMessage: a message longer than maxChars is refused, not truncated, and nothing is returned.
func TestK6xCibaCompactBindingMessageTooLong(t *testing.T) {
	full, err := cibaCompactBindingMessage(l7xStepUp(), math.Inf(1))
	if err != nil || full == "" {
		t.Fatalf("%q %v", full, err)
	}
	if got, err := cibaCompactBindingMessage(l7xStepUp(), float64(len(full))); err != nil || got != full {
		t.Fatalf("at the limit: %q %v", got, err)
	}
	got, err := cibaCompactBindingMessage(l7xStepUp(), float64(len(full)-1))
	if got != "" || err == nil || !strings.Contains(err.Error(), "refusing to truncate") {
		t.Fatalf("over the limit: %q %v", got, err)
	}
}
