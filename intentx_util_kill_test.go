package pca

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestIxTryTurnsPanicsIntoErrors(t *testing.T) {
	want := errors.New("boom")
	if out, err := ixTry(func() any { panic(want) }); out != nil || err != want {
		t.Fatalf("error panic: %v %v", out, err)
	}
	if out, err := ixTry(func() any { panic("text") }); out != nil || err == nil || err.Error() != "text" {
		t.Fatalf("string panic: %v %v", out, err)
	}
	if out, err := ixTry(func() any { return 5 }); out != 5 || err != nil {
		t.Fatalf("no panic: %v %v", out, err)
	}
}

func TestIxInNumberMarkers(t *testing.T) {
	if v := ixIn(map[string]any{"$num": "Infinity"}); v != math.Inf(1) {
		t.Fatalf("Infinity: %v", v)
	}
	if v := ixIn(map[string]any{"$num": "-Infinity"}); v != math.Inf(-1) {
		t.Fatalf("-Infinity: %v", v)
	}
	if v, ok := ixIn(map[string]any{"$num": "NaN"}).(float64); !ok || !math.IsNaN(v) {
		t.Fatalf("NaN: %v", v)
	}
	// a marker object with another member is an ordinary object
	m, ok := ixIn(map[string]any{"$num": "Infinity", "x": 1.0}).(map[string]any)
	if !ok || m["$num"] != "Infinity" {
		t.Fatalf("marker with a sibling: %v", m)
	}
}

func TestIxOutShapes(t *testing.T) {
	if v := ixOut(math.Inf(-1)); v.(map[string]any)["$num"] != "-Infinity" {
		t.Fatalf("-Inf: %v", v)
	}
	if v := ixOut([]any{1.0, math.NaN()}).([]any); len(v) != 2 || v[0] != 1.0 || v[1].(map[string]any)["$num"] != "NaN" {
		t.Fatalf("[]any: %v", v)
	}
	if v := ixOut([]string{"a", "b"}).([]any); len(v) != 2 || v[0] != "a" || v[1] != "b" {
		t.Fatalf("[]string: %v", v)
	}
	if v := ixOut([]float64{2, math.Inf(1)}).([]any); len(v) != 2 || v[0] != 2.0 || v[1].(map[string]any)["$num"] != "Infinity" {
		t.Fatalf("[]float64: %v", v)
	}
	if v := ixOut([]int{3, 4}).([]any); len(v) != 2 || v[0] != 3.0 || v[1] != 4.0 {
		t.Fatalf("[]int: %v", v)
	}
	if v := ixOut(7); v != 7.0 {
		t.Fatalf("int: %v", v)
	}
}

func TestIxTruthyAndNums(t *testing.T) {
	for v, want := range map[string]bool{"zero": false, "nan": false, "one": true} {
		in := map[string]any{"zero": 0.0, "nan": math.NaN(), "one": 1.0}[v]
		if ixTruthy(in) != want {
			t.Fatalf("truthy(%s)", v)
		}
	}
	if ixTruthy(json.Number("0")) || !ixTruthy(json.Number("2")) {
		t.Fatal("json.Number truthiness")
	}
	if n, ok := ixNums(1.5).(json.Number); !ok || n != json.Number("1.5") {
		t.Fatalf("ixNums: %v", n)
	}
}
