package pca

import "testing"

func TestN3xSlhDsaSignatureSizeConstant(t *testing.T) {
	if SlhDsaSha2256sSignatureBytes != 29792 {
		t.Fatalf("%d", SlhDsaSha2256sSignatureBytes)
	}
}

func TestN3xMlDsa87KeygenSeedLength(t *testing.T) {
	want := "mlDsa87Keygen: seed must be 32 bytes"
	if _, err := MlDsa87Keygen(make([]byte, 31)); err == nil || err.Error() != want {
		t.Fatalf("short: %v", err)
	}
	if _, err := MlDsa87Keygen(make([]byte, 33)); err == nil || err.Error() != want {
		t.Fatalf("long: %v", err)
	}
}

func TestN3xCompositeSignRefusesOversizeContext(t *testing.T) {
	ed := make([]byte, 32)
	ml, err := MlDsa65Keygen(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompositeSign(ed, ml.SecretKey, []byte("m"), make([]byte, 256)); err == nil || err.Error() != "compositeRepresentative: ctx exceeds 255 bytes" {
		t.Fatalf("ctx 256: %v", err)
	}
}
