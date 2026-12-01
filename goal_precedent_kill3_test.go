package pca

import "testing"

// A parameter the signed witness never carried is beyond its ceiling even when its quantity is zero.
func TestM5xGpLookupExtraParamBeyondCeiling(t *testing.T) {
	fx := killGpAppended(t)
	params := map[string]any{"amount": killGpQ(5), "fee": killGpQ(0)}
	c := map[string]any{"act": goalMkAct("pay", "orders/1", params, nil)}
	if hit := fx.log.Lookup(fx.pol, fx.space, c, goalNum(2000)); hit != nil {
		t.Fatalf("an extra parameter beyond the signed ceiling: %v", hit)
	}
}
