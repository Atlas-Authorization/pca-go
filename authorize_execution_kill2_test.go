package pca

import "testing"

// The Threshold hook is forwarded to the assurance report: a passing threshold check rests on that hook, which carries
// no label, so its level reads "unknown" (not the empty level of a check with no hook behind it).
func TestL17AuthorizeExecutionForwardsThresholdHook(t *testing.T) {
	p, _, op, opts := l14Exec(t, nil)
	calls := 0
	opts.Hooks.Threshold = func(map[string]any, map[string]any) ThresholdResult { calls++; return ThresholdResult{OK: true} }
	d := AuthorizeExecution(p, op, opts)
	if !d.Allow || d.Assurance == nil || calls == 0 {
		t.Fatalf("%+v calls=%d", d, calls)
	}
	c, ok := d.Assurance.Get("threshold")
	if !ok || c.Outcome != "pass" || c.Level != "unknown" {
		t.Fatalf("threshold assurance: %+v %v", c, ok)
	}
	// no hook: the check is absent or carries no level
	p, _, op, opts = l14Exec(t, nil)
	d = AuthorizeExecution(p, op, opts)
	if c, ok := d.Assurance.Get("threshold"); ok && c.Level != "" {
		t.Fatalf("no hook: %+v", c)
	}
}
