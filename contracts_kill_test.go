package pca

import "testing"

func TestContractIDStringCharacters(t *testing.T) {
	// U+E000 is the first code point above the surrogate range: it is an ordinary character
	if id, err := ContractID(""); err != nil || id == "" {
		t.Fatalf("U+E000: %q %v", id, err)
	}
	if id, err := ContractID("퟿"); err != nil || id == "" {
		t.Fatalf("U+D7FF: %q %v", id, err)
	}
	if _, err := ContractID("\xed\xa0\x80"); err == nil {
		t.Fatal("a lone surrogate has no canonical hash")
	}
}
