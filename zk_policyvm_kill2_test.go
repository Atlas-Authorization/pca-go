package pca

import (
	"errors"
	"strings"
	"testing"
)

func n5yOnes(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = "1"
	}
	return out
}

// A commitment that is not base64url yields no field element.
func TestN5yCommitmentFieldErrorHasNoValue(t *testing.T) {
	if s, err := CommitmentField("!!"); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
}

// A failed conversion or lookup returns zero beside its error.
func TestN5yQuantizeErrorsReturnZero(t *testing.T) {
	if v, err := zkToU64("x", "w"); err == nil || v != 0 {
		t.Errorf("zkToU64: %d %v", v, err)
	}
	if v, err := zkCodeFor("verb", "q", map[string]any{"v": 1}, true); err == nil || v != 0 {
		t.Errorf("strict catalog: %d %v", v, err)
	}
	if v, err := zkParamScalar("not an object", "x"); err == nil || v != 0 || err.Error() != "policyvm quantize: params is not an object" {
		t.Errorf("params: %d %v", v, err)
	}
}

// A scalar parameter text must be only decimal digits, and not empty.
func TestN5yParamScalarTextMustBeDigits(t *testing.T) {
	for _, s := range []string{"", "1a", "-1", " 1"} {
		v, err := zkParamScalar(map[string]any{"x": s}, "x")
		if err == nil || v != 0 || err.Error() != "policyvm quantize: paramScalar is not a non-negative integer" {
			t.Errorf("%q: %d %v", s, v, err)
		}
	}
}

func TestN5yQuantizeInputsMustBeObjects(t *testing.T) {
	if _, err := QuantizeActionStruct(5); err == nil || err.Error() != "policyvm quantize: action is missing" {
		t.Errorf("action: %v", err)
	}
	if _, err := QuantizePlanStruct(5); err == nil || err.Error() != "policyvm quantize: plan is missing" {
		t.Errorf("plan: %v", err)
	}
	if _, err := QuantizePolicyStruct(map[string]any{}); err == nil || err.Error() != "policyvm quantize: policy weights are missing" {
		t.Errorf("weights: %v", err)
	}
}

// A plan resource missing from a strict catalog is refused.
func TestN5yQuantizePlanResourceStrict(t *testing.T) {
	plan := map[string]any{"verb": "v", "resource": "zz", "semanticDist": 1, "planSalt": 1}
	opts := map[string]any{"strictCatalog": true, "verbCodes": map[string]any{"v": 1}, "resourceCodes": map[string]any{"r": 2}}
	if got, err := QuantizePlanStruct(plan, opts); err == nil || !strings.Contains(err.Error(), "resource") {
		t.Errorf("%v %v", got, err)
	}
}

// A pin function that panics refuses the proof instead of crashing the verifier.
func TestN5yContextPinFunctionPanicRefuses(t *testing.T) {
	ps := n5yOnes(15)
	if ok, err := PolicyVmContextMatches(ps, false, func() any { panic("clock down") }); ok || err != nil {
		t.Errorf("func() any: %v %v", ok, err)
	}
	if ok, err := PolicyVmContextMatches(ps, false, func() map[string]any { panic("clock down") }); ok || err != nil {
		t.Errorf("func() map: %v %v", ok, err)
	}
}

// Without a bundled key or a directory the verifier fails with the directory error.
func TestN5yKeyOfReportsMissingCircuitsDir(t *testing.T) {
	t.Setenv("ATLAS_PCA_CIRCUITS_DIR", "")
	_, want := zkCircuitsPath("circuits/build/x.json")
	if want == nil {
		t.Fatal("precondition: the circuits path needs a directory")
	}
	if _, err := zkKeyOf(map[string]any{}, nil, "circuits/build/x.json"); err == nil || err.Error() != want.Error() {
		t.Fatalf("%v, want %v", err, want)
	}
}

// A null pin is an error, not a refusal, when it comes through the full verifier.
func TestN5yVerifyReportsNullPin(t *testing.T) {
	env := zkKillCanonEnvelope(n5yOnes(15), "pca-policyvm-v1")
	ok, err := VerifyPolicyVmProof(env, map[string]any{"expect": map[string]any{"now": nil}})
	if ok || err == nil || errors.Is(err, ErrGroth16BackendMissing) {
		t.Fatalf("%v %v", ok, err)
	}
}
