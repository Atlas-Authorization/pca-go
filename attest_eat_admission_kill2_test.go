package pca

import (
	"strings"
	"testing"
)

// minTier is optional (default affirming), and only affirming or affirming-hw-rooted are accepted when given.
func TestKill2EatAdmissionMinTierValidation(t *testing.T) {
	run := func(o map[string]any) map[string]any {
		return EatAdmissionEvidence("not a token", nil, o)
	}
	for name, o := range map[string]map[string]any{
		"absent":              {},
		"affirming":           {"minTier": "affirming"},
		"affirming-hw-rooted": {"minTier": "affirming-hw-rooted"},
	} {
		r := run(o)
		reason, _ := r["reason"].(string)
		if r["ok"] != false || r["bound"] != false || reason == "invalid minTier" || !strings.Contains(reason, "token is not a string") {
			t.Errorf("%s: %v", name, r)
		}
	}
	for name, mt := range map[string]any{"warning": "warning", "rejected": "rejected", "number": 3.0, "null": nil, "empty": ""} {
		r := run(map[string]any{"minTier": mt})
		if r["ok"] != false || r["bound"] != false || r["reason"] != "invalid minTier" {
			t.Errorf("%s: %v", name, r)
		}
	}
}

func TestKill2EatRuntimeDigestNullMeasurementThrows(t *testing.T) {
	v := map[string]any{"ok": true, "claims": map[string]any{"measurements": []any{nil}}}
	r, err := EatRuntimeDigestFromEat(v, "", "")
	if err == nil || r != nil || !strings.Contains(err.Error(), "Cannot read properties of null") {
		t.Fatalf("%v %v", r, err)
	}
}
