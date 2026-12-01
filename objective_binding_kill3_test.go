package pca

import (
	"reflect"
	"testing"
)

func TestM5xObStringsSkipsNonStrings(t *testing.T) {
	if got := obStrings([]any{"a", 1.0, nil, "b"}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("got %v", got)
	}
}

// A committed calibration digest needs the instance's calibration set, even when the digest is that of the empty set.
func TestM5xResolveObjectiveRiskMissingCalibrationSet(t *testing.T) {
	commit, _, _, _, act, instance := obFixture(t)
	cd, err := CalibrationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := commit(map[string]any{"calibration_digest": cd})
	got := ResolveObjectiveRisk(obGrant(c, true), act, instance, nil, nil)
	if want := l6ObjDeny("calibration set does not match the committed digest"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
