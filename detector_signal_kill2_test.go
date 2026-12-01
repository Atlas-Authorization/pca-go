package pca

import "testing"

func n7xDetInput(t *testing.T, cats []any, receipts func(ctx DetectorAdapterContext) []any) map[string]any {
	t.Helper()
	ctx := detKillCtx(t)
	dig, err := DetectorInputDigest(ctx.Content)
	if err != nil {
		t.Fatal(err)
	}
	pol := detSigPolicy(ctx.Key.Public, 1)
	if cats != nil {
		pol["detectors"].([]any)[0].(map[string]any)["categories"] = cats
	}
	return map[string]any{"receipts": receipts(ctx), "policy": pol, "input_digests": []any{dig}, "now": jsNumber(float64(ctx.Now))}
}

func n7xRec(t *testing.T, ctx DetectorAdapterContext, cats []string) map[string]any {
	t.Helper()
	r, err := detectorReceipt(ctx, true, cats)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// An invalid receipt after a deny never raises the signal back to escalate.
func TestN7xDetectorSignalStaysDenyAfterAnInvalidReceipt(t *testing.T) {
	in := n7xDetInput(t, nil, func(ctx DetectorAdapterContext) []any { return []any{n7xRec(t, ctx, []string{"x"}), "junk"} })
	o := DetectorSignal(in)
	if o.Signal != "deny" || len(o.Rejected) != 1 || o.Rejected[0].Index != 1 {
		t.Fatalf("%+v", o)
	}
}

// A receipt whose categories the detector does not act on is skipped; the receipts after it still count.
func TestN7xDetectorSignalNonActingReceiptDoesNotStopTheFold(t *testing.T) {
	in := n7xDetInput(t, []any{"y"}, func(ctx DetectorAdapterContext) []any {
		return []any{n7xRec(t, ctx, []string{"x"}), n7xRec(t, ctx, []string{"y"})}
	})
	o := DetectorSignal(in)
	if o.Signal != "deny" || len(o.Flagged) != 1 || o.Flagged[0] != "gw" || len(o.Rejected) != 0 {
		t.Fatalf("%+v", o)
	}
}
