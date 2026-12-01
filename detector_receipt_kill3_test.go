package pca

import (
	"math"
	"testing"
)

// Content with no canonical encoding makes the receipt fail, not carry an empty digest.
func TestK2xDetectorReceiptUnhashableContentErrors(t *testing.T) {
	ctx := detKillCtx(t)
	ctx.Content = math.NaN()
	got, err := detectorReceipt(ctx, false, nil)
	if err == nil || got != nil {
		t.Fatalf("%v %v", got, err)
	}
}
