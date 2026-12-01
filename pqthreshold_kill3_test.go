package pca

import (
	"strings"
	"testing"
)

// The hybrid step-up reports the threshold hook's verdict as the core check "threshold": a refused hook is recorded as false
// (present, not merely absent) while the core itself still allows.
func TestN2wPqtStepUpRecordsThresholdCheck(t *testing.T) {
	g := killFixGrant(t)
	p := killFixPCActn(t, g, killAction{})
	out, err := VerifyHybridStepUp(map[string]any{"pcactn": p}, map[string]any{
		"pqPublicKeys": []any{}, "grant": g.Grant, "nowEpoch": float64(killFixNow), "audience": killFixAud,
	})
	if err != nil {
		t.Fatal(err)
	}
	core, ok := out["core"].(Verdict)
	if !ok {
		t.Fatalf("core is %T", out["core"])
	}
	if !core.Allow {
		t.Fatalf("the core must allow the fixture: %q", core.Reason)
	}
	v, has := core.Checks["threshold"]
	if !has || v {
		t.Fatalf("threshold check: present=%v value=%v", has, v)
	}
	if out["allow"] != false {
		t.Fatalf("allow %v", out["allow"])
	}
	if r, _ := out["reason"].(string); !strings.HasPrefix(r, "threshold: ") {
		t.Fatalf("reason %q", r)
	}
}
