package pca

import (
	"math"
	"strings"
	"testing"
)

func TestN5wObjCanonRefusal(t *testing.T) {
	s, err := objCanon(math.NaN())
	if s != "" || err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("objCanon(NaN) = %q, %v", s, err)
	}
}

func TestN5wObjLowerCaseIgnorables(t *testing.T) {
	const A, B, S = "Α", "Β", "Σ"
	for in, want := range map[string]string{
		A + "‧" + S:           "α‧ς",
		A + "﹕" + S:           "α﹕ς",
		A + S + "‧" + B:       "ασ‧β",
		A + S + "﹕" + B:       "ασ﹕β",
		" ." + S:                   " .σ",
	} {
		if got := objLower(in); got != want {
			t.Fatalf("objLower(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestN5wValidateVectorNegativeZero(t *testing.T) {
	out, err := ValidateVector([]float64{math.Copysign(0, -1)}, 1)
	if err != nil || len(out) != 1 || out[0] != 0 || math.Signbit(out[0]) {
		t.Fatalf("ValidateVector(-0) = %v, %v", out, err)
	}
}

func TestN5wNativeConfigBounds(t *testing.T) {
	c := DefaultNativeConfig()
	c["ngramMin"], c["ngramMax"] = 8.0, 8.0
	e, err := NativeHashEmbedder(c)
	if err != nil || e.ngramMin != 8 || e.ngramMax != 8 {
		t.Fatalf("ngram 8..8: %v", err)
	}
	c = DefaultNativeConfig()
	c["extra"] = math.NaN()
	if _, err := NativeHashEmbedder(c); err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("a non-finite committed value: %v", err)
	}
}

func TestN5wNativeEmbedRefusesNonFiniteParam(t *testing.T) {
	e, err := NativeHashEmbedder(DefaultNativeConfig())
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.Embed(CanonicalAction{Verb: "v", Resource: "r", Params: map[string]any{"x": math.NaN()}})
	if err == nil || v != nil {
		t.Fatalf("a non-finite param embedded: %v, %v", v, err)
	}
}

func n5wByoDesc() ByoDescriptor {
	return ByoDescriptor{"name": "m", "dims": 8.0, "quantization": map[string]any{"bits": 8.0, "scale": 1.0}, "inputEncoding": ByoInputEncoding}
}

func n5wInfer(string) ([]float64, error) { return make([]float64, 8), nil }

func TestN5wByoDescriptorRefusals(t *testing.T) {
	if _, err := NewByoEmbedder(n5wByoDesc(), n5wInfer, nil); err != nil {
		t.Fatal(err)
	}
	d := n5wByoDesc()
	d["dims"] = 0.0
	if _, err := NewByoEmbedder(d, n5wInfer, nil); err == nil || err.Error() != "byo: dims must be a positive integer" {
		t.Fatalf("dims 0: %v", err)
	}
	d = n5wByoDesc()
	delete(d, "quantization")
	if _, err := NewByoEmbedder(d, n5wInfer, nil); err == nil || err.Error() != "byo: invalid quantization" {
		t.Fatalf("no quantization: %v", err)
	}
	d = n5wByoDesc()
	d["extra"] = math.NaN()
	if _, err := NewByoEmbedder(d, n5wInfer, nil); err == nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("non-finite descriptor: %v", err)
	}
}

func TestN5wByoEmbedRefusesUnencodableAction(t *testing.T) {
	e, err := NewByoEmbedder(n5wByoDesc(), n5wInfer, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.Embed(CanonicalAction{Verb: "v", Resource: "r", Params: map[string]any{"x": math.NaN()}})
	if err == nil || v != nil {
		t.Fatalf("an un-encodable action embedded: %v, %v", v, err)
	}
}

// n5wEmb is an embedder whose successive vectors are scripted.
type n5wEmb struct {
	id    string
	cfg   any
	dims  int
	vecs  [][]float64
	calls int
}

func (f *n5wEmb) ModelID() string { return f.id }
func (f *n5wEmb) Config() any     { return f.cfg }
func (f *n5wEmb) Dims() int       { return f.dims }
func (f *n5wEmb) Embed(CanonicalAction) ([]float64, error) {
	i := f.calls
	if i >= len(f.vecs) {
		i = len(f.vecs) - 1
	}
	f.calls++
	return f.vecs[i], nil
}

func n5wGoodVec() []float64 { return []float64{1, 2, 3, 4, 5, 6, 7, 8} }

func TestN5wCommitGoalRefusesUnhashableConfig(t *testing.T) {
	e := &n5wEmb{id: "m", cfg: map[string]any{"x": math.NaN()}, dims: 8, vecs: [][]float64{n5wGoodVec()}}
	g, err := CommitGoal(e, ObjAction{Verb: "v", Resource: "r"})
	if err == nil || g != nil || err.Error() != "canonicalize: non-finite number" {
		t.Fatalf("CommitGoal = %v, %v", g, err)
	}
}

func TestN5wVerifyGoalCommitmentReasons(t *testing.T) {
	e := &n5wEmb{id: "m", cfg: map[string]any{"a": 1.0}, dims: 8, vecs: [][]float64{n5wGoodVec()}}
	goal, err := CommitGoal(e, ObjAction{Verb: "v", Resource: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if r := VerifyGoalCommitment(goal, e); r != "" {
		t.Fatalf("a fresh commitment: %q", r)
	}
	// a key missing from the commitment
	g := map[string]any{"metric": ObjMetric, "epsilon": 0.5, "embedderModelId": "m", "config": map[string]any{}}
	if r := VerifyGoalCommitment(g, e); r != "canonicalize: unsupported type undefined" {
		t.Fatalf("missing goalVector: %q", r)
	}
	// a config that cannot be hashed
	g = map[string]any{"metric": ObjMetric, "epsilon": 0.5, "embedderModelId": "m", "config": map[string]any{"x": math.NaN()}, "goalVector": []any{}}
	if r := VerifyGoalCommitment(g, e); r != "canonicalize: non-finite number" {
		t.Fatalf("unhashable config: %q", r)
	}
	// the same model id with a different config
	other := &n5wEmb{id: "m", cfg: map[string]any{"a": 2.0}, dims: 8, vecs: [][]float64{n5wGoodVec()}}
	if r := VerifyGoalCommitment(goal, other); r != "embedder config mismatch" {
		t.Fatalf("config mismatch: %q", r)
	}
}

func TestN5wCommittedDistanceRefusesBadVector(t *testing.T) {
	e := &n5wEmb{id: "m", cfg: map[string]any{"a": 1.0}, dims: 8, vecs: [][]float64{n5wGoodVec(), {1, 2, 3}}}
	goal, err := CommitGoal(e, ObjAction{Verb: "v", Resource: "r"})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := CanonicalizeAction(ObjAction{Verb: "v", Resource: "r"})
	if err != nil {
		t.Fatal(err)
	}
	c := CommittedDistanceChecked(ca, goal, e)
	if c.OK || c.Reason != "vector must have exactly 8 components" {
		t.Fatalf("CommittedDistanceChecked = %+v", c)
	}
}

func n5wRiskCtx() *ObjectiveRiskContext {
	d := "not-the-digest"
	return &ObjectiveRiskContext{
		Registry: NewInMemoryInverseRegistry(), Graph: NewObjResourceGraph(),
		Commitments: RiskCommitments{CalibrationDigest: &d}, Calibration: []float64{math.NaN()},
	}
}

func TestN5wObjectiveRiskUnhashableCalibration(t *testing.T) {
	res, err := ObjectiveRisk(ObjAction{Verb: "v", Resource: "r"}, n5wRiskCtx())
	if err == nil || res.Valid {
		t.Fatalf("a calibration set with a non-finite score: %+v, %v", res, err)
	}
	out := ObjectiveRiskResolve(n5wRiskCtx(), "blastRadius", map[string]any{"action": map[string]any{"action": map[string]any{"verb": "v", "resource": "r"}}})
	reason, _ := out["reason"].(string)
	if out["valid"] != false || !strings.HasPrefix(reason, "objective oracle error (fail closed): ") {
		t.Fatalf("ObjectiveRiskResolve = %v", out)
	}
}
