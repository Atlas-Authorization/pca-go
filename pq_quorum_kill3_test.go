package pca

import "testing"

// An absent target id is left out of the digest, not written as a null member.
func TestK2xRotationDigestOmitsAbsentId(t *testing.T) {
	with, err := rotationDigestValue("x", jsNumber(3), true, true)
	if err != nil {
		t.Fatal(err)
	}
	without, err := rotationDigestValue("x", jsNumber(3), false, true)
	if err != nil {
		t.Fatal(err)
	}
	if with == without {
		t.Fatal("a digest that names the target set differs from one that does not")
	}
	other, err := rotationDigestValue("y", jsNumber(3), false, true)
	if err != nil || other != without {
		t.Fatalf("an absent id carries no value: %v", err)
	}
}
