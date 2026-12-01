package pca

import "testing"

// With an even repetition count a tied vote is a 0, never a 1.
func TestK2xPufRepDecodeTieIsZero(t *testing.T) {
	got := pufRepDecode([]byte{1, 0, 1, 1, 0, 0}, 2)
	if len(got) != 3 || got[0] != 0 || got[1] != 1 || got[2] != 0 {
		t.Fatalf("got %v", got)
	}
}

// A length of one is the smallest valid one, and an omitted runner falls back to the default.
func TestK2xTpmEkProviderMinimalOptions(t *testing.T) {
	p, err := NewTpmEkPufProvider(TpmEkPufOptions{ID: "tpm", Length: 1})
	if err != nil || p == nil {
		t.Fatalf("%v %v", p, err)
	}
	if p.run == nil {
		t.Fatal("the default runner must be filled in")
	}
	if _, err := NewTpmEkPufProvider(TpmEkPufOptions{ID: "tpm", Length: 0}); err == nil {
		t.Fatal("length 0 is refused")
	}
}
