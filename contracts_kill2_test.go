package pca

import "testing"

func TestP5xContractIDArrayIsAddressedByIndex(t *testing.T) {
	want, err := HashCanonical(map[string]any{"0": "a", "1": "b"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ContractID([]any{"a", "b"})
	if err != nil || got != want {
		t.Fatalf("got %q, %v want %q", got, err, want)
	}
}

func TestP5xContractIDLoneSurrogateReturnsEmptyID(t *testing.T) {
	id, err := ContractID("\xed\xa0\x80")
	if err == nil || id != "" {
		t.Fatalf("got %q, %v", id, err)
	}
	id, err = ContractID(nil)
	if err == nil || id != "" {
		t.Fatalf("nil: %q, %v", id, err)
	}
}
