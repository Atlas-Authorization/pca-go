package pca

import "testing"

func detSigPolicy(pk string, nKeys int) map[string]any {
	keys := make([]any, nKeys)
	for i := range keys {
		keys[i] = map[string]any{"pk": pk}
	}
	return map[string]any{"detectors": []any{map[string]any{"id": "gw", "keys": keys, "on_suspicious": "deny", "max_age_ms": jsNumber(1000)}}}
}

func TestDetectorSignalKillKeyCountBounds(t *testing.T) {
	for n, want := range map[int]bool{0: false, 1: true, 8: true, 9: false} {
		got := DetectorPolicyError(detSigPolicy("k", n)) == ""
		if got != want {
			t.Errorf("%d keys: accepted=%v", n, got)
		}
	}
}

func TestDetectorSignalKillAgeAndClockBoundaries(t *testing.T) {
	ctx := detKillCtx(t)
	rec, err := detectorReceipt(ctx, true, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	dig, err := DetectorInputDigest(ctx.Content)
	if err != nil {
		t.Fatal(err)
	}
	run := func(now int64) DetectorOutcome {
		return DetectorSignal(map[string]any{"receipts": []any{rec}, "policy": detSigPolicy(ctx.Key.Public, 1), "input_digests": []any{dig}, "now": jsNumber(float64(now))})
	}
	iat := ctx.Now
	if o := run(iat + 1000); o.Signal != "deny" || len(o.Flagged) != 1 || len(o.Rejected) != 0 {
		t.Errorf("age == max_age_ms is fresh: %+v", o)
	}
	if o := run(iat + 1001); o.Signal != "escalate" || len(o.Rejected) != 1 || o.Rejected[0].Reason != "detector 'gw': stale" {
		t.Errorf("one ms past: %+v", o)
	}
	if o := run(iat); o.Signal != "deny" || len(o.Rejected) != 0 {
		t.Errorf("iat == now is not from the future: %+v", o)
	}
	if o := run(iat - 1); o.Signal != "escalate" || len(o.Rejected) != 1 || o.Rejected[0].Reason != "detector 'gw': from the future" {
		t.Errorf("iat > now: %+v", o)
	}
}

func TestDetectorSignalKillNoReceiptsIsAnEmptyNotNilRejectionList(t *testing.T) {
	ctx := detKillCtx(t)
	o := DetectorSignal(map[string]any{"policy": detSigPolicy(ctx.Key.Public, 1), "input_digests": []any{}, "now": jsNumber(1)})
	if o.Signal != "ok" || o.Rejected == nil || len(o.Rejected) != 0 || o.Flagged == nil {
		t.Errorf("%+v", o)
	}
}
