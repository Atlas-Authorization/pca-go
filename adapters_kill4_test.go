package pca

import "testing"

func TestP5xAdapterProvenanceHeadersNilBundleIsEmpty(t *testing.T) {
	h, err := AdapterProvenanceHeaders(nil)
	if err != nil || len(h) != 0 {
		t.Fatalf("got %v, %v", h, err)
	}
}

func TestP5xAdapterJsStringFallsBackToSprint(t *testing.T) {
	if got := adapterJsString([]int{1}); got != "[1]" {
		t.Fatalf("got %q", got)
	}
	if got := adapterJsString("abc"); got != "abc" {
		t.Fatalf("got %q", got)
	}
}
