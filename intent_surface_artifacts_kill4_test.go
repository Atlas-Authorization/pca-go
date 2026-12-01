package pca

import "testing"

func TestM5xIsaTimesMustBeNonNegativeIntegers(t *testing.T) {
	for name, v := range map[string]any{"negative": -1.0, "fraction": 1.5, "string": "1"} {
		l := isaLabels()
		l["issued_at"] = v
		if r := labelsWireReason(l); r != "'labels.issued_at' must be a non-negative safe integer" {
			t.Errorf("issued_at %s: %q", name, r)
		}
		f := isaFact()
		f["t_obs"] = v
		if r := factWireReason(f); r != "'fact.t_obs' must be a non-negative safe integer" {
			t.Errorf("t_obs %s: %q", name, r)
		}
	}
}
