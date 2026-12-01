package pca

import "testing"

func TestM5xScittConsistencyRejectsEmptyFirstTree(t *testing.T) {
	r := make([]byte, 32)
	if ScittVerifyConsistencyPath(0, 0, r, r, nil) {
		t.Fatal("a proof from an empty tree is rejected")
	}
	if ScittVerifyConsistencyPath(0, 1, r, r, nil) {
		t.Fatal("a proof from an empty tree is rejected")
	}
}

func TestM5xScittDecodeInclusionProofReportsCborError(t *testing.T) {
	bad := []byte{0x1c}
	_, want := ScittCborDecode(bad)
	if want == nil {
		t.Fatal("precondition: the bytes are not canonical CBOR")
	}
	if _, err := ScittDecodeInclusionProof(bad); err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}
