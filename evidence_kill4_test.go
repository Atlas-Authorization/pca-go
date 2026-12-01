package pca

import (
	"reflect"
	"strings"
	"testing"
)

func p5xEvidShapeBundle(acc map[string]any) map[string]any {
	b := map[string]any{
		"v": jsNumber(1), "kind": "pca-intent-evidence",
		"subject":      map[string]any{"pcactn_digest": "a", "aud": "b", "session": "c"},
		"statement":    map[string]any{"commit": "x"},
		"session_root": map[string]any{"v": jsNumber(1), "kind": "pca-intent-session", "session": "s", "intent_ref": "i", "expires_at": jsNumber(5), "principals": []any{map[string]any{"key": "k"}}},
		"schema":       map[string]any{"doc": map[string]any{"kind": "pca-action-schema", "sig": map[string]any{}}},
		"root_grant":   map[string]any{},
		"canaries":     map[string]any{"asked": jsNumber(0), "false_yes": jsNumber(0), "false_no": jsNumber(0)},
		"accumulator":  acc,
	}
	for _, k := range []string{"maps", "answers", "canary_labels", "deltas", "pcactns", "verdicts", "effects", "revocation_epochs", "anchors"} {
		b[k] = []any{}
	}
	return b
}

func TestP5xEvidShapeAccumulatorEventDeltaAndSequencerKeys(t *testing.T) {
	ev := func(delta any) map[string]any {
		return map[string]any{"acc": "a", "post": jsNumber(1), "pcactn_digest": "p", "delta": delta, "status": "ok"}
	}
	bad := p5xEvidShapeBundle(map[string]any{"holder": "site_local", "events": []any{ev(jsNumber(-1))}})
	if got := EvidenceBundleShapeError(bad); got != "accumulator.events[0].delta must be a non-negative integer" {
		t.Fatalf("negative delta: %q", got)
	}
	keys := p5xEvidShapeBundle(map[string]any{"holder": "site_local", "events": []any{}, "sequencer_keys": "x"})
	if got := EvidenceBundleShapeError(keys); got != "accumulator.sequencer_keys must be an array" {
		t.Fatalf("sequencer_keys: %q", got)
	}
	ok := p5xEvidShapeBundle(map[string]any{"holder": "site_local", "events": []any{ev(jsNumber(0))}, "sequencer_keys": []any{}})
	if got := EvidenceBundleShapeError(ok); strings.HasPrefix(got, "accumulator.") {
		t.Fatalf("a valid accumulator must pass its own checks: %q", got)
	}
}

func TestP5xEvidBundleDigestRefusesAnUndefinedCommit(t *testing.T) {
	b := map[string]any{"statement": map[string]any{}, "effects": []any{}}
	for _, k := range []string{"maps", "answers", "canary_labels", "deltas", "pcactns", "verdicts", "revocation_epochs", "anchors"} {
		b[k] = []any{}
	}
	d, err := EvidenceBundleDigest(b)
	if d != "" || err == nil || !strings.Contains(err.Error(), "canonicalize: undefined member") {
		t.Fatalf("digest %q err %v", d, err)
	}
}

func TestP5xEvidSortKeepsEqualElementsInOrder(t *testing.T) {
	l := []any{"x", "y", "z"}
	evidSort(l, func(a, c any) float64 { return 0 })
	if !reflect.DeepEqual(l, []any{"x", "y", "z"}) {
		t.Fatalf("%v", l)
	}
}

func TestP5xEvidPlainKeepsNonNumbers(t *testing.T) {
	if got := evidPlain(evidUndef); got != evidUndef {
		t.Fatalf("%v", got)
	}
}

func TestP5xEvidGetArrayLength(t *testing.T) {
	if got := evidGet([]any{"a", "b", "c"}, "length"); got != jsNumber(3) {
		t.Fatalf("%v", got)
	}
}

func TestP5xEvidLeafCapsGroupsAndSkips(t *testing.T) {
	const p = "f"
	leaf := func(v float64) map[string]any { return map[string]any{"field": p, "op": "lte", "value": jsNumber(v)} }
	// a group that also names the field is read as a group: only its all_of members count
	g := map[string]any{"all_of": []any{leaf(1)}, "field": p, "op": "lte", "value": jsNumber(9)}
	if got := evidLeafCaps([]any{g}, p); !reflect.DeepEqual(got, []float64{1}) {
		t.Fatalf("all_of group: %v", got)
	}
	any1 := map[string]any{"any_of": []any{leaf(1)}, "field": p, "op": "lte", "value": jsNumber(9)}
	not1 := map[string]any{"not": leaf(1), "field": p, "op": "lte", "value": jsNumber(9)}
	if got := evidLeafCaps([]any{any1, not1}, p); len(got) != 0 {
		t.Fatalf("any_of / not groups yield nothing: %v", got)
	}
	// a skipped condition never ends the scan
	other := map[string]any{"field": "g", "op": "lte", "value": jsNumber(1)}
	ref := map[string]any{"field": p, "ref": "r", "op": "lte", "value": jsNumber(2)}
	if got := evidLeafCaps([]any{other, ref, leaf(3)}, p); !reflect.DeepEqual(got, []float64{3}) {
		t.Fatalf("%v", got)
	}
}
