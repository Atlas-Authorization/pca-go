package pca

import (
	"encoding/json"
	"testing"
)

// A number is rendered the way JavaScript String(n) does, not with Go's default float formatting.
func TestM3xAdapterJsStringRendersNumbersLikeJavaScript(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{{float64(100000000), "100000000"}, {json.Number("1.50"), "1.5"}, {float64(0.5), "0.5"}} {
		if got := adapterJsString(c.in); got != c.want {
			t.Errorf("adapterJsString(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Recording a tool result without a recorder is a no-op, not a nil dereference.
func TestM3xAdapterRecordToolResultWithoutRecorder(t *testing.T) {
	if err := AdapterRecordToolResult(nil, "tool", "output"); err != nil {
		t.Fatal(err)
	}
}
