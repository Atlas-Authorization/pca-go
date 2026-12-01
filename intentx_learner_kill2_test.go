package pca

import (
	"math"
	"reflect"
	"testing"
)

func ixk2Panics(f func()) (p bool) {
	defer func() {
		if recover() != nil {
			p = true
		}
	}()
	f()
	return false
}

func TestIntentLearnerKill2LogOfTheLargestFloat(t *testing.T) {
	// scaling by 2^54 is for subnormals only: a normal value that large would overflow to +Inf
	if got := ixLog2(math.MaxFloat64); math.Abs(got-1024) > 1e-9 || got >= 1024.0000000001 {
		t.Fatalf("log2(MaxFloat64) = %v", got)
	}
}

func TestIntentLearnerKill2BoxTablesNumeric(t *testing.T) {
	vs := map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "a"}}}
	contains, nChoice := ixLrBuildBoxTables(vs, []int{3})
	want := []byte{1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1}
	if len(contains) != 1 || !reflect.DeepEqual(contains[0], want) || !reflect.DeepEqual(nChoice, []int{6}) {
		t.Fatalf("%v %v", contains, nChoice)
	}
}

func TestIntentLearnerKill2BoxTablesCategorical(t *testing.T) {
	vs := map[string]any{"dims": []any{map[string]any{"kind": "cat", "path": "c"}}}
	contains, nChoice := ixLrBuildBoxTables(vs, []int{2})
	if len(contains) != 1 || !reflect.DeepEqual(contains[0], []byte{1, 0, 0, 1, 1, 1}) || !reflect.DeepEqual(nChoice, []int{3}) {
		t.Fatalf("%v %v", contains, nChoice)
	}
}

func TestIntentLearnerKill2CategoricalEnumerationLimitIsTwenty(t *testing.T) {
	vs := map[string]any{"dims": []any{map[string]any{"kind": "cat", "path": "c"}}}
	if ixk2Panics(func() { ixLrBuildBoxTables(vs, []int{20}) }) {
		t.Fatal("20 values are within the exact enumeration limit")
	}
	if !ixk2Panics(func() { ixLrBuildBoxTables(vs, []int{21}) }) {
		t.Fatal("21 values must be refused")
	}
}

func TestIntentLearnerKill2AtomicTests(t *testing.T) {
	vs := map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "a"}}}
	got := ixLrAtomicTests(vs, 3, []int{0, 1, 2}, []int{3})
	want := [][]byte{{1, 0, 0}, {1, 1, 0}, {0, 1, 1}, {0, 0, 1}, {0, 1, 0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	// every cell has the same index: a test that holds everywhere or nowhere distinguishes nothing and is dropped
	if got := ixLrAtomicTests(vs, 2, []int{0, 0}, []int{2}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestIntentLearnerKill2UnionsReachTheThirdLevel(t *testing.T) {
	boxes := [][]byte{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}}
	sets, cx := ixLrEnumerateUnions(boxes, 3, 1000, "v")
	if len(sets) != 7 || !reflect.DeepEqual(cx, []int{1, 1, 1, 2, 2, 2, 3}) || !reflect.DeepEqual(sets[6], []byte{1, 1, 1}) {
		t.Fatalf("%v %v", sets, cx)
	}
}

func TestIntentLearnerKill2DecisionListComplexityAndWork(t *testing.T) {
	tests := [][]byte{{1, 0}, {1, 0}}
	sets, cx := ixLrEnumerateDecisionLists(tests, 2, 1, 1000, "v")
	if len(sets) == 0 || !reflect.DeepEqual(sets[0], []byte{1, 1}) || cx[0] != 1 {
		t.Fatalf("the empty list with default 1 costs one rule: %v %v", sets, cx)
	}
	// work: depth 1 is 4 steps, depth 2 is 8 more (two distinct states times two tests times two labels)
	if ixk2Panics(func() { ixLrEnumerateDecisionLists(tests, 2, 2, 12, "v") }) {
		t.Fatal("12 steps are within the cap: equal states must be merged")
	}
	if !ixk2Panics(func() { ixLrEnumerateDecisionLists(tests, 2, 2, 11, "v") }) {
		t.Fatal("a step that decides nothing new still counts toward the cap")
	}
}
