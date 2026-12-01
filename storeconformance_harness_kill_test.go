package pca

import (
	"math"
	"strings"
	"testing"
)

func TestStoreFileRecorderRefusesAnUnopenablePath(t *testing.T) {
	if r, err := NewStoreFileRecorder(t.TempDir(), "p"); err == nil {
		_ = r.Close()
		t.Fatal("a directory cannot be opened as the history file")
	}
}

func TestStoreJSStringOfNullIsNull(t *testing.T) {
	if got := storeJSString(nil); got != "null" {
		t.Fatalf("got %q", got)
	}
}

// A two-member line has no id slot: it is torn, never indexed.
func TestStoreParseHistoryShortLineIsTorn(t *testing.T) {
	ops, torn, pending := StoreParseHistory("[\"a\",\"b\"]\n")
	if len(ops) != 0 || torn != 1 || pending != 0 {
		t.Fatalf("ops %d torn %d pending %d", len(ops), torn, pending)
	}
}

func TestStoreFormatReportShowsUnresolvedKeys(t *testing.T) {
	r := StoreSuiteReport{Adapter: "a", Status: "unresolved", Tests: []StoreTestReport{
		{Test: "t", Kind: "consume", Status: "unresolved", Ops: 1, Keys: 1, Unresolved: 3},
	}}
	if got := StoreFormatReport(r, 2); !strings.Contains(got, "3 unresolved key(s) (over the search budget)") {
		t.Fatalf("report: %s", got)
	}
}

func TestStoreWriteJSONShapes(t *testing.T) {
	w := func(v any) string {
		var b strings.Builder
		storeWriteJSON(&b, v, "")
		return b.String()
	}
	if got := w([]storeKV{}); got != "{}" {
		t.Fatalf("empty object: %q", got)
	}
	if got := w([]storeKV{{"a", 1}}); got != "{\n  \"a\": 1\n}" {
		t.Fatalf("one member: %q", got)
	}
	if got := w([]any{true, false}); got != "[\n  true,\n  false\n]" {
		t.Fatalf("bools: %q", got)
	}
	if got := w([]any{math.Inf(1), math.NaN(), 2.0}); got != "[\n  null,\n  null,\n  2\n]" {
		t.Fatalf("floats: %q", got)
	}
}
