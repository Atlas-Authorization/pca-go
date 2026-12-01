package pca

import "testing"

// intentx_ramp_trust.go Record: a ramp with no learner returns the error and no record.
func TestN1xTrustRampRecordError(t *testing.T) {
	ramp, err := NewIntentTrustRamp(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ramp.Record(map[string]any{"verb": "v"}, "principal-confirm")
	if err == nil || rec != nil {
		t.Fatalf("%v %v", rec, err)
	}
}
