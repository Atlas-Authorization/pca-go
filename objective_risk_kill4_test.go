package pca

import (
	"math"
	"reflect"
	"testing"
)

func TestP2xObjHashRefusesNonFinite(t *testing.T) {
	if h, err := objHash(math.NaN()); h != "" || err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("objHash: %q %v", h, err)
	}
	if id, err := ByoModelID(ByoDescriptor{"x": math.NaN()}); id != "" || err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("ByoModelID: %q %v", id, err)
	}
}

func TestP2xObjToNumber(t *testing.T) {
	if objToNumber(nil) != 0 || objToNumber(false) != 0 || objToNumber(true) != 1 {
		t.Fatalf("nil %v false %v true %v", objToNumber(nil), objToNumber(false), objToNumber(true))
	}
}

func TestP2xObjNormValueNormalisesListElements(t *testing.T) {
	got, err := objNormValue([]any{"é", 1.0})
	if err != nil || !reflect.DeepEqual(got, []any{"é", 1.0}) {
		t.Fatalf("got %#v %v", got, err)
	}
}

func TestP2xObjLowerSigmaLooksOnlyAtTheNearestLetter(t *testing.T) {
	// the nearest non-ignorable character before the sigma is a letter; what lies before that letter does not matter.
	if got := objLower("1ΑΣ"); got != "1ας" {
		t.Fatalf("got %q", got)
	}
	if got := objLower("Α ΑΣ"); got != "α ας" {
		t.Fatalf("got %q", got)
	}
}

func TestP2xCanonicalizeActionRefusesNonStrings(t *testing.T) {
	const want = "canonicalAction: verb/resource must be strings"
	for name, a := range map[string]any{
		"verb not a string":     map[string]any{"verb": 5.0, "resource": "r"},
		"resource not a string": map[string]any{"verb": "v", "resource": 5.0},
		"not an action":         5.0,
	} {
		if _, err := CanonicalizeAction(a); err == nil || err.Error() != want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestP2xAddNodeAgainKeepsItsEdges(t *testing.T) {
	g := NewObjResourceGraph()
	g.AddNode(ResourceNode{ID: "a"}).AddNode(ResourceNode{ID: "b"})
	if err := g.AddEdge(ResourceEdge{From: "a", To: "b", Kind: "k"}); err != nil {
		t.Fatal(err)
	}
	g.AddNode(ResourceNode{ID: "a", Harm: map[string]float64{"x": 1}})
	if got := g.Reachable("a", nil); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("got %v", got)
	}
}

func TestP2xObjVecOfNonNumberIsNaN(t *testing.T) {
	out := objVecOf([]any{1.0, "x"}, 2)
	if len(out) != 2 || out[0] != 1 || !math.IsNaN(out[1]) {
		t.Fatalf("got %v", out)
	}
}

func TestP2xObjParamLeavesPropagatesAnError(t *testing.T) {
	var out []string
	if err := objParamLeaves([]any{1.0, math.NaN()}, "", &out); err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("list: %v", err)
	}
	out = nil
	if err := objParamLeaves(map[string]any{"k": math.NaN()}, "", &out); err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("map: %v", err)
	}
}

func TestP2xByoQuantizationBitsLowerBound(t *testing.T) {
	d := n5wByoDesc()
	d["quantization"] = map[string]any{"bits": 1.0, "scale": 1.0}
	if _, err := NewByoEmbedder(d, n5wInfer, nil); err == nil || err.Error() != "byo: invalid quantization" {
		t.Fatalf("1 bit: %v", err)
	}
	d["quantization"] = map[string]any{"bits": 2.0, "scale": 1.0}
	if _, err := NewByoEmbedder(d, n5wInfer, nil); err != nil {
		t.Fatalf("2 bits: %v", err)
	}
}

func TestP2xCommitGoalReturnsTheEmbedderError(t *testing.T) {
	g, err := CommitGoal(k4xErrEmb{}, ObjAction{Verb: "v", Resource: "r"})
	if err == nil || g != nil || err.Error() != "boom" {
		t.Fatalf("got %v %v", g, err)
	}
}

func TestP2xVerifyGoalCommitmentChecksTheGoalVector(t *testing.T) {
	e := &n5wEmb{id: "m", cfg: map[string]any{"a": 1.0}, dims: 8, vecs: [][]float64{n5wGoodVec()}}
	goal, err := CommitGoal(e, ObjAction{Verb: "v", Resource: "r"})
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string]any{}
	for k, v := range goal {
		bad[k] = v
	}
	bad["goalVector"] = []any{1.0}
	if r := VerifyGoalCommitment(bad, e); r == "" {
		t.Fatal("a goal vector of the wrong length verified")
	}
}

func TestP2xConformalThresholdWithoutAValue(t *testing.T) {
	q, ok := ConformalThreshold([]float64{1, 2, 3}, 2)
	if ok || q != 0 {
		t.Fatalf("got %v %v", q, ok)
	}
}
