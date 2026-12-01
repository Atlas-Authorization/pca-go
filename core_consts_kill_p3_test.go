package pca

import "testing"

// wire constants shared with the reference implementation.
func TestP3xCoreConstantsMatchTheReference(t *testing.T) {
	for name, c := range map[string][2]int{
		"PcactnWireVersion":              {PcactnWireVersion, 2},
		"ForbidCertVersion":              {ForbidCertVersion, 1},
		"TemplateVersion":                {TemplateVersion, 1},
		"MaxJSONBytes":                   {MaxJSONBytes, 1 << 20},
		"MaxRegexSourceCharsPerDocument": {MaxRegexSourceCharsPerDocument, 8192},
		"MaxRegexStepsPerDocument":       {MaxRegexStepsPerDocument, 5_000_000},
		"LessCat1SignatureMinBytes":      {LessCat1SignatureMinBytes, 1153},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %d, want %d", name, c[0], c[1])
		}
	}
}
