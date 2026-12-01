package pca

import "testing"

func TestN3yGpCaseOfNeedsVerbAndResource(t *testing.T) {
	for name, act := range map[string]map[string]any{
		"no resource": {"verb": "pay"},
		"no verb":     {"resource": "orders/1"},
	} {
		_, err := anlTry(func() any { return goalPrecedentCaseOf(map[string]any{"pcactn": map[string]any{"action": act}}) })
		if err == nil || err.Error() != "the signed action has no verb and resource" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestN3yGpNowClampEdges(t *testing.T) {
	if got := goalPrecedentNow(float64(maxSafeInt)); got != int64(maxSafeInt) {
		t.Fatalf("the largest safe integer is kept: %d", got)
	}
	if got := goalPrecedentNow(-float64(maxSafeInt)); got != -int64(maxSafeInt) {
		t.Fatalf("the smallest safe integer is kept: %d", got)
	}
}

func TestN3yGpLookupSkipsATrailingRevocationOfAnotherEntry(t *testing.T) {
	fx := killGpAppended(t)
	e := fx.log.Entries[0]
	rev := goalSignRevocation(map[string]any{"target_entry": "not-an-entry", "policy_digest": fx.pol, "cell": e["cell"]}, fx.kp)
	fx.log.push(map[string]any{"kind": "revocation", "revocation": rev})
	if hit := fx.log.Lookup(fx.pol, fx.space, killGpCase(5, true), goalNum(2000)); hit == nil || hit["decision"] != "allow" {
		t.Fatalf("the earlier answer is still live: %v", hit)
	}
}
