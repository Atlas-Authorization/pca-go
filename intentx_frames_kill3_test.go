package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestM2xUniqSortedUtf8DropsDuplicates(t *testing.T) {
	got := ixUniqSortedUtf8([]string{"b", "a", "b", "a", "a"})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("%v", got)
	}
}

func m2xFrameSpec(state []any, deltas []any) map[string]any {
	return map[string]any{"state": state, "writes": map[string]any{"v": []any{"n"}},
		"post": []any{map[string]any{"id": "p1", "verb": "v", "deltas": deltas, "where": []any{}}}}
}

func TestM2xCheckFrameRefusesANonStringStateVariable(t *testing.T) {
	action := map[string]any{"verb": "v", "resource": "r"}
	r := ixCheckFrame(m2xFrameSpec([]any{float64(5)}, []any{}), action, map[string]any{}, map[string]any{}, map[string]any{})
	if s := fmt.Sprint(r["missing"]); !strings.Contains(s, "state variable is not a string") {
		t.Fatalf("missing: %v (%v)", r["missing"], r)
	}
}

func TestM2xCheckFrameStopsAtTheFirstViolatedDelta(t *testing.T) {
	deltas := []any{map[string]any{"path": "n", "by": float64(1)}, map[string]any{"path": "zz", "by": float64(1)}}
	action := map[string]any{"verb": "v", "resource": "r"}
	pre := map[string]any{"n": map[string]any{"digest": "d1", "value": float64(0)}}
	post := map[string]any{"n": map[string]any{"digest": "d2", "value": float64(5)}}
	r := ixCheckFrame(m2xFrameSpec([]any{"n"}, deltas), action, pre, post, map[string]any{})
	if m, _ := r["missing"].([]any); len(m) != 0 {
		t.Fatalf("a violated delta ends the scan: missing %v", m)
	}
	if pv, _ := r["postViolated"].([]any); len(pv) != 1 {
		t.Fatalf("postViolated: %v", r["postViolated"])
	}
}
