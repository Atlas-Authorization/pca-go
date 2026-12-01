package pca

import (
	"reflect"
	"testing"
)

func TestN4xNvMeetMayTouchNeedsEveryReading(t *testing.T) {
	grant := []any{lane1NvGrant("a", "v", lane1NvExact())}
	goal := func(touch []any) map[string]any {
		return lane1NvGoal(map[string]any{"grants": grant, "deleg": map[string]any{"maxDepth": 3.0, "narrowOnly": true, "mayTouch": touch}})
	}
	touch := func(a, b []any) any {
		return lane1NvMeet(t, goal(a), goal(b))["deleg"].(map[string]any)["mayTouch"]
	}
	if got := touch([]any{"a"}, []any{"a"}); !reflect.DeepEqual(got, []any{"a&a"}) {
		t.Fatalf("both readings allow it: %v", got)
	}
	if got := touch([]any{"a"}, []any{}); !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("the second reading does not: %v", got)
	}
	if got := touch([]any{}, []any{"a"}); !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("the first reading does not: %v", got)
	}
}

// A bound over grants that no merged grant derives from is dropped, and the bounds after it are still merged.
func TestN4xNvMeetSkipsABoundWithNoDerivedGrants(t *testing.T) {
	dead := lane1NvBound("b0", "count", 1, "warn").(map[string]any)
	dead["sel"] = map[string]any{"k": "gids", "gids": []any{"zzz"}}
	g0 := lane1NvGoal(map[string]any{"bounds": []any{dead, lane1NvBound("b2", "sum", 9, "warn")}})
	out := lane1NvMeet(t, g0, lane1NvGoal(nil))
	bs := out["bounds"].([]any)
	if len(bs) != 1 || bs[0].(map[string]any)["bid"] != "b2" {
		t.Fatalf("bounds %v", bs)
	}
}

// Two readings of the same bound that both only warn keep warning.
func TestN4xNvMeetMergedBoundOnlyDeniesWhenAReadingDenies(t *testing.T) {
	g0 := lane1NvGoal(map[string]any{"bounds": []any{lane1NvBound("b1", "count", 5, "warn")}})
	g1 := lane1NvGoal(map[string]any{"bounds": []any{lane1NvBound("b1", "count", 5, "warn")}})
	bs := lane1NvMeet(t, g0, g1)["bounds"].([]any)
	if len(bs) != 1 || bs[0].(map[string]any)["onExceed"] != "warn" {
		t.Fatalf("bounds %v", bs)
	}
}

// The merged idle limit is the smallest positive one, whatever the reading order.
func TestN4xNvMeetMaxIdleIsTheSmallestPositive(t *testing.T) {
	idle := func(n float64) map[string]any {
		return lane1NvGoal(map[string]any{"validity": map[string]any{"notBefore": 0.0, "notAfter": 100.0, "maxIdle": n}})
	}
	for _, c := range [][]float64{{5, 9}, {9, 5}} {
		v := lane1NvMeet(t, idle(c[0]), idle(c[1]))["validity"].(map[string]any)
		if v["maxIdle"] != 5.0 {
			t.Fatalf("%v: %v", c, v["maxIdle"])
		}
	}
}
