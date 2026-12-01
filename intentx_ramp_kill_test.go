package pca

import "testing"

func TestNewIntentDriftDetectorKeepsGivenParameters(t *testing.T) {
	d, err := NewIntentDriftDetector(0.1, 0.5, 2)
	if err != nil {
		t.Fatal(err)
	}
	if d.rho0 != 0.1 || d.rho1 != 0.5 || d.h != 2 {
		t.Fatalf("rho0=%v rho1=%v h=%v", d.rho0, d.rho1, d.h)
	}
}

func TestNewIntentDriftDetectorZeroTakesDefaults(t *testing.T) {
	d, err := NewIntentDriftDetector(0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d.rho0 != 0.02 || d.rho1 != 0.25 || d.h != DetLn(100) {
		t.Fatalf("rho0=%v rho1=%v h=%v", d.rho0, d.rho1, d.h)
	}
}

func TestNewIntentDriftDetectorRefusesBadParameters(t *testing.T) {
	if d, err := NewIntentDriftDetector(0.5, 0.25, 2); err == nil || d != nil {
		t.Fatal("rho0 must be below rho1")
	}
	if d, err := NewIntentDriftDetector(0.1, 0.5, -1); err == nil || d != nil {
		t.Fatal("h must be positive")
	}
}
