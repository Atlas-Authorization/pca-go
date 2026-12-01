package pca

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestN3yStoreJSStringValues(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{
		{true, "true"}, {false, "false"}, {map[string]any{}, "[object Object]"}, {[]any{}, ""},
		{[]any{"a", nil, "b"}, "a,,b"}, {[]any{[]any{"x", "y"}, true}, "x,y,true"}, {2.5, "2.5"}, {struct{}{}, ""},
	} {
		if got := storeJSString(c.in); got != c.want {
			t.Errorf("%#v: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestN3yStoreJSNumberValues(t *testing.T) {
	for _, c := range []struct {
		in   any
		want float64
	}{{nil, 0}, {true, 1}, {false, 0}, {"", 0}, {"  ", 0}, {" 12 ", 12}} {
		if got := storeJSNumber(c.in); got != c.want {
			t.Errorf("%#v: got %v want %v", c.in, got, c.want)
		}
	}
	if got := storeJSNumber("x"); !math.IsNaN(got) {
		t.Errorf("a non-numeric string is NaN: %v", got)
	}
}

func TestN3yStoreParseHistoryTornLines(t *testing.T) {
	// a line that is not JSON, and one that is JSON but not a list, are both torn
	ops, torn, pending := StoreParseHistory("not json\n{\"a\":1}\n")
	if len(ops) != 0 || torn != 2 || pending != 0 {
		t.Fatalf("ops %d torn %d pending %d", len(ops), torn, pending)
	}
}

func TestN3yStoreRecorderCompleteNormalizesTheResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.jsonl")
	r, err := NewStoreFileRecorder(path, "p")
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range []string{"true", "false", "maybe"} {
		r.Complete(r.Invoke("c", "consume", "k", 1, 2), res)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var results []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(l, `["r"`) {
			results = append(results, l[strings.LastIndex(l, ",")+1:])
		}
	}
	if strings.Join(results, " ") != `"true"] "false"] "unknown"]` {
		t.Fatalf("results: %v", results)
	}
}

func TestN3yStoreFormatReportViolationHow(t *testing.T) {
	mk := func(min bool) StoreSuiteReport {
		return StoreSuiteReport{Adapter: "a", Status: "failed", Tests: []StoreTestReport{{Test: "t", Kind: "consume", Status: "failed", Ops: 1, Keys: 1,
			Violations: []StoreKeyResult{{Key: "k", Ops: 2, Method: "m", Minimized: min}}}}}
	}
	if got := StoreFormatReport(mk(true), 2); !strings.Contains(got, "decided by m): minimal counterexample:") {
		t.Fatalf("minimized: %s", got)
	}
	if got := StoreFormatReport(mk(false), 2); !strings.Contains(got, "decided by m): violating history (not shrunk):") {
		t.Fatalf("not minimized: %s", got)
	}
}
