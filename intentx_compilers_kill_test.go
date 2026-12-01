package pca

import "testing"

func TestIxIsJsSpaceBoundaries(t *testing.T) {
	for _, r := range []rune{0x1680, 0x2000, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff, 0xa0, ' '} {
		if !ixIsJsSpace(r) {
			t.Errorf("U+%04X is JavaScript whitespace", r)
		}
	}
	for _, r := range []rune{0x167f, 0x1681, 0x1fff, 0x200b, 0x202a, 0x202e, 0x2060, 0x3001, 0xff00, 0xfeff - 1, 'a'} {
		if ixIsJsSpace(r) {
			t.Errorf("U+%04X is not JavaScript whitespace", r)
		}
	}
}

func TestIxH2EndpointsAreZero(t *testing.T) {
	if ixH2(0) != 0 || ixH2(1) != 0 {
		t.Fatalf("the entropy of a certain event is 0: %v %v", ixH2(0), ixH2(1))
	}
}

func TestIxParseSlotsKeepsMinWhenMaxAbsent(t *testing.T) {
	out := ixParseSlotsJSON(`{"verbs":[],"constraints":[{"path":"action.resource","min":3}]}`, nil)
	cs, _ := out["slots"].(map[string]any)["constraints"].([]any)
	if len(cs) != 1 {
		t.Fatalf("constraint dropped: %v", out)
	}
	if m, _ := cs[0].(map[string]any)["min"].(float64); m != 3 {
		t.Fatalf("min must be read even when max is absent: %v", cs[0])
	}
}
