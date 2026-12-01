package pca

import (
	"strings"
	"testing"
)

// runtime data of exactly maxLenientJSONBytes is still parsed (the cap is inclusive).
func TestP3xAzureRuntimeDataAtTheCapIsParsed(t *testing.T) {
	head := `{"user-data":"`
	rd := []byte(head + strings.Repeat("a", maxLenientJSONBytes-len(head)-2) + `"}`)
	if len(rd) != maxLenientJSONBytes {
		t.Fatalf("fixture length %d", len(rd))
	}
	report := append(append([]byte{}, sha256Sum(rd)...), make([]byte, 32)...)
	got := checkAzureRuntimeDataBinding(report, rd, &AttestationBinding{})
	if got == "runtime data is not valid JSON" {
		t.Fatalf("a runtime-data blob at exactly the cap was refused as invalid JSON")
	}
}
