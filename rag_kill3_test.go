package pca

import (
	"errors"
	"reflect"
	"testing"
)

func p4xRagDoc(id any) map[string]any {
	return map[string]any{"id": id, "acl": map[string]any{"relation": "can_view", "object": "document:d"}}
}

func p4xRagPermit() []any {
	return []any{map[string]any{"verb": "can_view", "resource": "document:*"}}
}

func p4xRagReason(t *testing.T, rec map[string]any, i int) any {
	t.Helper()
	ds, _ := rec["decisions"].([]any)
	if i >= len(ds) {
		t.Fatalf("no decision %d in %v", i, rec["decisions"])
	}
	return ds[i].(map[string]any)["reason"]
}

// A report whose errors member is an object counts as incomplete only when its length member is a positive number.
func TestP4xRagCompilePolicyReportErrorsLength(t *testing.T) {
	for _, c := range []struct {
		name   string
		errors any
		want   bool
	}{
		{"object, length 2", map[string]any{"length": float64(2)}, true},
		{"object, length 1", map[string]any{"length": float64(1)}, true},
		{"object, length 0", map[string]any{"length": float64(0)}, false},
		{"object, no length", map[string]any{}, false},
		{"list of one", []any{"e"}, true},
		{"empty list", []any{}, false},
		{"non-empty string", "e", true},
		{"empty string", "", false},
		{"number", float64(5), false},
		{"bool", true, false},
	} {
		pol := map[string]any{"predicates": []any{}, "report": map[string]any{"errors": c.errors}}
		got, err := RagCompilePolicy(pol)
		if err != nil || got["incomplete"] != c.want {
			t.Errorf("%s: incomplete = %v (err %v), want %v", c.name, got["incomplete"], err, c.want)
		}
	}
}

func TestP4xRagFilterRefusesAnUncompilablePolicy(t *testing.T) {
	bad := map[string]any{"predicates": []any{}, "report": map[string]any{}}
	out, rec, err := RagFilterDocuments("user:a", []any{p4xRagDoc("d")}, bad, nil)
	if err == nil || err.Error() != "compilePolicy: report.errors is required" || out != nil || rec != nil {
		t.Fatalf("%v %v %v", out, rec, err)
	}
	r, err := RagWithPcaFilter(func(string, int) ([]any, error) { return nil, nil }, "user:a", bad, nil)
	if err == nil || r != nil {
		t.Fatalf("the wrapper must refuse it at construction: %v %v", r, err)
	}
}

func TestP4xRagRetrieveReturnsTheRetrieverError(t *testing.T) {
	boom := errors.New("index down")
	r, err := RagWithPcaFilter(func(string, int) ([]any, error) { return []any{p4xRagDoc("d")}, boom }, "user:a", p4xRagPermit(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := r.Retrieve("q", 3); err != boom || out != nil {
		t.Fatalf("%v %v", out, err)
	}
	if r.LastDecision() != nil {
		t.Error("a failed retrieval leaves no decision")
	}
}

// Custom readers replace the defaults one by one.
func TestP4xRagCustomReaders(t *testing.T) {
	pr := map[string]any{"id": "user:a"}
	idDoc := []any{map[string]any{"key": "custom", "acl": map[string]any{"relation": "can_view", "object": "document:d"}}}
	getID := func(doc any, _ int) (any, error) { return doc.(map[string]any)["key"], nil }
	out, rec, err := RagFilterDocuments(pr, idDoc, p4xRagPermit(), &RagFilterOptions{GetID: getID})
	if err != nil || len(out) != 1 || !reflect.DeepEqual(rec["allowedIds"], []any{"custom"}) {
		t.Fatalf("custom id reader: %v %v %v", out, rec["allowedIds"], err)
	}
	aclDoc := []any{map[string]any{"id": "a", "grants": []any{map[string]any{"relation": "can_view", "object": "document:d"}}}}
	getAcls := func(doc any) (any, error) { return doc.(map[string]any)["grants"], nil }
	out, rec, err = RagFilterDocuments(pr, aclDoc, p4xRagPermit(), &RagFilterOptions{GetAcls: getAcls})
	if err != nil || len(out) != 1 || !reflect.DeepEqual(rec["allowedIds"], []any{"a"}) {
		t.Fatalf("custom acl reader: %v %v %v", out, rec["allowedIds"], err)
	}
	// an options value with no readers keeps both defaults
	out, rec, err = RagFilterDocuments(pr, []any{p4xRagDoc("d")}, p4xRagPermit(), &RagFilterOptions{})
	if err != nil || len(out) != 1 || !reflect.DeepEqual(rec["allowedIds"], []any{"d"}) {
		t.Fatalf("default readers: %v %v %v", out, rec["allowedIds"], err)
	}
}

// One failing reader is enough to drop the document, whichever it is.
func TestP4xRagEitherReaderFailureDropsTheDocument(t *testing.T) {
	boom := errors.New("unreadable")
	for name, opts := range map[string]*RagFilterOptions{
		"id reader":  {GetID: func(any, int) (any, error) { return "d", boom }},
		"acl reader": {GetAcls: func(any) (any, error) { return nil, boom }},
	} {
		out, rec, err := RagFilterDocuments("user:a", []any{p4xRagDoc("d")}, p4xRagPermit(), opts)
		if err != nil || len(out) != 0 {
			t.Fatalf("%s: %v %v", name, out, err)
		}
		if r := p4xRagReason(t, rec, 0); r != "unreadable document metadata (fail closed)" {
			t.Errorf("%s: reason %v", name, r)
		}
		if !reflect.DeepEqual(rec["droppedIds"], []any{"doc#0"}) {
			t.Errorf("%s: droppedIds %v", name, rec["droppedIds"])
		}
	}
}

// The decision digest covers the principal, which must have a canonical form.
func TestP4xRagFilterReturnsTheDigestError(t *testing.T) {
	if _, _, err := RagFilterDocuments(map[string]any{"id": "user:a"}, []any{}, p4xRagPermit(), nil); err != nil {
		t.Fatalf("precondition: a plain principal digests: %v", err)
	}
	out, rec, err := RagFilterDocuments(map[string]any{"id": "user:\xed\xa0\x80"}, []any{}, p4xRagPermit(), nil)
	if err == nil || out != nil || rec != nil {
		t.Fatalf("a principal id with a lone surrogate has no canonical form: %v %v %v", out, rec, err)
	}
}

func p4xRagSources(t *testing.T, rec *ProvenanceRecorder) []any {
	t.Helper()
	var out []any
	for _, r := range rec.Receipts() {
		out = append(out, r["source"])
	}
	return out
}

func TestP4xRagRecorderSourceNames(t *testing.T) {
	rec, err := NewProvenanceRecorder(ProvenanceRecorderOptions{Mediator: "m", Kid: "k"})
	if err != nil {
		t.Fatal(err)
	}
	docs := []any{p4xRagDoc("x"), p4xRagDoc(""), p4xRagDoc(float64(5))}
	out, _, err := RagFilterDocuments("user:a", docs, p4xRagPermit(), &RagFilterOptions{Recorder: rec})
	if err != nil || len(out) != 3 {
		t.Fatalf("%v %v", out, err)
	}
	// a string id names the segment; an empty or non-string id falls back to the position among the admitted documents
	if got := p4xRagSources(t, rec); !reflect.DeepEqual(got, []any{"x", "doc#1", "doc#2"}) {
		t.Fatalf("sources %v", got)
	}
}

// An id reader that fails when asked again leaves the positional name, whatever id it also returned.
func TestP4xRagRecorderIgnoresAnIdFromAFailedRead(t *testing.T) {
	rec, err := NewProvenanceRecorder(ProvenanceRecorderOptions{Mediator: "m", Kid: "k"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	getID := func(any, int) (any, error) {
		calls++
		if calls == 1 {
			return "first", nil
		}
		return "second", errors.New("late failure")
	}
	out, _, err := RagFilterDocuments("user:a", []any{p4xRagDoc("d")}, p4xRagPermit(), &RagFilterOptions{GetID: getID, Recorder: rec})
	if err != nil || len(out) != 1 || calls != 2 {
		t.Fatalf("%v %v calls=%d", out, err, calls)
	}
	if got := p4xRagSources(t, rec); !reflect.DeepEqual(got, []any{"doc#0"}) {
		t.Fatalf("sources %v", got)
	}
}

func TestP4xRagRecorderFailureIsReturned(t *testing.T) {
	str := "\xed\xa0\x80"
	opts := func(rec *ProvenanceRecorder) *RagFilterOptions {
		return &RagFilterOptions{
			GetID:    func(any, int) (any, error) { return "d", nil },
			GetAcls:  func(any) (any, error) { return p4xRagDoc("d")["acl"], nil },
			Recorder: rec,
		}
	}
	if out, _, err := RagFilterDocuments("user:a", []any{str}, p4xRagPermit(), opts(nil)); err != nil || len(out) != 1 {
		t.Fatalf("precondition: the string document is admitted: %v %v", out, err)
	}
	rec, err := NewProvenanceRecorder(ProvenanceRecorderOptions{Mediator: "m", Kid: "k"})
	if err != nil {
		t.Fatal(err)
	}
	out, d, err := RagFilterDocuments("user:a", []any{str}, p4xRagPermit(), opts(rec))
	if err == nil || out != nil || d != nil {
		t.Fatalf("a document the recorder cannot digest must fail the call: %v %v %v", out, d, err)
	}
}
