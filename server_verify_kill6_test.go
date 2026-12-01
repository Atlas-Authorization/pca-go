package pca

import "testing"

// A wire-form failure is terminal: the verdict names the wire reason and nothing else is evaluated.
func TestK14xSvWireFailureIsTerminal(t *testing.T) {
	_, p, o := l7zSVBase(t)
	p["zz_unknown"] = 1
	v := l7zSV(p, o)
	if v["allow"] != false {
		t.Fatalf("allowed: %v", v)
	}
	c := l7zChecks(t, v)
	if c["wire"] != "fail" || c["malformed"] != "fail" || len(c) != 2 {
		t.Fatalf("checks: %v", c)
	}
	if r := l7zReasons(v); r != "wire: unknown field 'zz_unknown'" {
		t.Fatalf("reasons: %s", r)
	}
}
