package pca

import (
	"reflect"
	"testing"
)

// A narrow merged grant listed ahead of a wildcard one does not end the acknowledgement walk.
func TestM6xNvMeetAckSkipsNarrowGrantAheadOfWildcard(t *testing.T) {
	gs := []any{lane1NvGrant("c", "w", lane1NvExact()), lane1NvGrant("a", "v", lane1NvAny())}
	g := lane1NvGoal(map[string]any{"grants": gs, "wildcardAck": []any{"a"}})
	if got := lane1NvAck(t, g, g); !reflect.DeepEqual(got, []any{"a&a"}) {
		t.Fatalf("wildcard after a narrow grant: %v", got)
	}
}

// Equal delegation depths keep the first reading's value (its number type), only a smaller one replaces it.
func TestM6xNvMeetEqualMaxDepthKeepsFirst(t *testing.T) {
	g0 := lane1NvGoal(nil)
	g1 := lane1NvGoal(map[string]any{"deleg": map[string]any{"maxDepth": 3, "narrowOnly": true, "mayTouch": []any{}}})
	d := lane1NvMeet(t, g0, g1)["deleg"].(map[string]any)
	if _, ok := d["maxDepth"].(float64); !ok {
		t.Fatalf("maxDepth %T", d["maxDepth"])
	}
}
