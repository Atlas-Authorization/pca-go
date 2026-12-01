package pca

import "testing"

// A question is still live at the instant it expires and gone one millisecond later.
func TestN4zWalletAnswerExpiryBoundary(t *testing.T) {
	c, _ := kwcChannel(t, nil) // the clock reads 1000
	live := kwcTypedItem(t, c, "q1", [][]int{{0}})
	exp := 1000.0
	live.expiresAt = &exp
	if r, err := c.Answer("q1", kwcYesTyped()); err != nil || r["ok"] != true {
		t.Fatalf("expiring exactly now must still answer: %v %v", r, err)
	}
	c2, _ := kwcChannel(t, nil)
	gone := kwcTypedItem(t, c2, "q1", [][]int{{0}})
	before := 999.0
	gone.expiresAt = &before
	r, err := c2.Answer("q1", kwcYesTyped())
	kwcCode(t, r, err, "expired")
	if c2.pending["q1"] != nil {
		t.Fatal("an expired question stays pending")
	}
}
