package pca

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP5xStoreWriteJSONNullsAndNegativeInfinity(t *testing.T) {
	w := func(v any) string {
		var b strings.Builder
		storeWriteJSON(&b, v, "")
		return b.String()
	}
	if got := w(nil); got != "null" {
		t.Fatalf("nil: %q", got)
	}
	if got := w(struct{}{}); got != "null" {
		t.Fatalf("an unsupported value: %q", got)
	}
	if got := w(math.Inf(-1)); got != "null" {
		t.Fatalf("-Inf: %q", got)
	}
}

func TestP5xStoreJSNumberOfANonScalarIsNaN(t *testing.T) {
	if got := storeJSNumber(map[string]any{}); !math.IsNaN(got) {
		t.Fatalf("an object is NaN: %v", got)
	}
}

func TestP5xStoreFileRecorderWritesNothingForAnUnencodableLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.jsonl")
	r, err := NewStoreFileRecorder(path, "p")
	if err != nil {
		t.Fatal(err)
	}
	r.Invoke("c", "consume", "k", math.NaN(), 1) // NaN has no JSON form
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 0 {
		t.Fatalf("nothing may be written for a line that failed to encode: %q", b)
	}
}
