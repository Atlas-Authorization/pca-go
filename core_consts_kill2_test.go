package pca

import "testing"

// The protocol limits and versions are wire contract values shared with every other implementation.
func TestN2xCoreConstsWireValues(t *testing.T) {
	for name, c := range map[string][2]int{
		"ForbidCertVersion": {ForbidCertVersion, 1}, "MaxPolicyClasses": {MaxPolicyClasses, 5},
		"MaxReplayComponentLen": {MaxReplayComponentLen, 512}, "MaxRepeat": {MaxRepeat, 64},
		"MaxRegexEvaluationsPerDocument": {MaxRegexEvaluationsPerDocument, 64},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %d, want %d", name, c[0], c[1])
		}
	}
}
