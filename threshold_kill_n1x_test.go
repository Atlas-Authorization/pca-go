package pca

import (
	"encoding/json"
	"testing"
)

// threshold.go thresholdT: a JSON number that is not a safe integer is refused with a zero value.
func TestN1xThresholdTJSONNumber(t *testing.T) {
	for _, s := range []string{"1.5", "1e0", "99999999999999999999"} {
		if got, ok := thresholdT(json.Number(s)); ok || got != 0 {
			t.Errorf("%s: %d %v", s, got, ok)
		}
	}
	if got, ok := thresholdT(json.Number("3")); !ok || got != 3 {
		t.Errorf("3: %d %v", got, ok)
	}
}
