package pca

import (
	"strings"
	"testing"
)

func TestL4AzureRuntimeDataOver16MiBIsRefused(t *testing.T) {
	rd := []byte(`{"user-data":"` + strings.Repeat("a", maxLenientJSONBytes) + `"}`)
	report := append(append([]byte{}, sha256Sum(rd)...), make([]byte, 32)...)
	got := checkAzureRuntimeDataBinding(report, rd, &AttestationBinding{})
	if got != "runtime data is not valid JSON" {
		t.Fatalf("got %q", got)
	}
}
