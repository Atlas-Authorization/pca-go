package pca

import "testing"

func TestM1xMeshPinProofUnknownHead(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := NewMeshDomain("d", kp)
	p, err := d.PinProof(map[string]any{}, map[string]any{"sig": "nope"})
	if p != nil || err == nil || err.Error() != "pinProof: unknown head" {
		t.Fatalf("got %v %v", p, err)
	}
}
