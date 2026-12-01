package pca

import (
	"math/big"
	"testing"
)

func TestP7xIntentCdfRecNumeratorRefusals(t *testing.T) {
	a := big.NewInt(0)
	if r, err := IntentCdfRecNumerator(-1, 0, a); err == nil || r != nil {
		t.Errorf("negative n: %v %v", r, err)
	}
	if r, err := IntentCdfRecNumerator(0, -1, a); err == nil || r != nil {
		t.Errorf("negative k: %v %v", r, err)
	}
	if r, err := IntentCdfRecNumerator(0, 0, a); err != nil || r == nil {
		t.Errorf("zero n and k: %v %v", r, err)
	}
}
