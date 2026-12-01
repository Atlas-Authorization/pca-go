package pca

import (
	"errors"
	"math"
	"testing"
)

func TestK4xObjCasedCoversEveryCasedClass(t *testing.T) {
	for _, r := range []rune{'A', 'a', 0x01C5, 0x00AA, 0x2160} {
		if !objCased(r) {
			t.Errorf("U+%04X should be cased", r)
		}
	}
	for _, r := range []rune{'1', ' ', '-'} {
		if objCased(r) {
			t.Errorf("U+%04X should not be cased", r)
		}
	}
}

func TestK4xObjCaseIgnorableBoundaries(t *testing.T) {
	for _, r := range []rune{0xFE52, 0xFE55, 0xFE13} {
		if !objCaseIgnorable(r) {
			t.Errorf("U+%04X should be case-ignorable", r)
		}
	}
	for _, r := range []rune{0xFE51, 0xFE53, 0xFE54, 'a'} {
		if objCaseIgnorable(r) {
			t.Errorf("U+%04X should not be case-ignorable", r)
		}
	}
}

func TestK4xObjNormValueSurfacesAnErrorFromAListElement(t *testing.T) {
	dup := map[string]any{"é": 1.0, "é": 2.0}
	n, err := objNormValue([]any{"x", dup})
	if err == nil || n != nil || err.Error() != "canonicalAction: duplicate key after NFC normalization" {
		t.Errorf("got %v %v", n, err)
	}
}

func TestK4xNativeConfigIsDeepCopiedIntoTheCommitment(t *testing.T) {
	c := DefaultNativeConfig()
	e, err := NativeHashEmbedder(c)
	if err != nil {
		t.Fatal(err)
	}
	c["fieldWeights"].(map[string]any)["verb"] = 999.0
	got := e.Config().(map[string]any)["fieldWeights"].(map[string]any)["verb"]
	if got != 4.0 {
		t.Errorf("the committed weight followed the caller's map: %v", got)
	}
}

func TestK4xByoAcceptsASingleDimension(t *testing.T) {
	d := n5wByoDesc()
	d["dims"] = 1.0
	e, err := NewByoEmbedder(d, func(string) ([]float64, error) { return []float64{0}, nil }, nil)
	if err != nil || e.Dims() != 1 {
		t.Fatalf("got %v %v", e, err)
	}
}

type k4xErrEmb struct{}

func (k4xErrEmb) ModelID() string { return "m" }
func (k4xErrEmb) Config() any     { return map[string]any{} }
func (k4xErrEmb) Dims() int       { return 8 }
func (k4xErrEmb) Embed(CanonicalAction) ([]float64, error) {
	return nil, errors.New("boom")
}

func TestK4xConformanceCheckFailsWhenTheEmbedderErrors(t *testing.T) {
	cases := []ConformanceCase{{Action: map[string]any{"verb": "v", "resource": "r"}, Vector: []float64{}}}
	if EmbedderConformanceCheck(k4xErrEmb{}, cases) {
		t.Error("an embedder error passed the conformance check")
	}
}

func TestK4xVerifyGoalCommitmentReportsAnUnhashableEmbedderConfig(t *testing.T) {
	e := &n5wEmb{id: "m", cfg: map[string]any{"a": 1.0}, dims: 8, vecs: [][]float64{n5wGoodVec()}}
	goal, err := CommitGoal(e, ObjAction{Verb: "v", Resource: "r"})
	if err != nil {
		t.Fatal(err)
	}
	bad := &n5wEmb{id: "m", cfg: map[string]any{"a": 1.0, "x": math.NaN()}, dims: 8, vecs: [][]float64{n5wGoodVec()}}
	if r := VerifyGoalCommitment(goal, bad); r != "canonicalize: non-finite number" {
		t.Errorf("got %q", r)
	}
}
