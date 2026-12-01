package pca

import "testing"

// The exported wire limits and sizes are part of the public contract; each value is the reference's.
func TestP1xApiConstsWireLimits(t *testing.T) {
	for name, c := range map[string][2]int{
		"EatAmdSevSnpSignedRegionEnd":    {EatAmdSevSnpSignedRegionEnd, 0x2a0},
		"AbeMaxPolicyDepth":              {AbeMaxPolicyDepth, 10},
		"OprfOutputBytes":                {OprfOutputBytes, 64},
		"MpcMinMacSoundnessBits":         {MpcMinMacSoundnessBits, 100},
		"VdfInsecureDevSetupDefaultBits": {VdfInsecureDevSetupDefaultBits, 2048},
		"TxnTokensMaxTokenChars":         {TxnTokensMaxTokenChars, 16384},
		"ActionMaxDescriptionBytes":      {ActionMaxDescriptionBytes, 1024},
		"ActionMaxVerbBytes":             {ActionMaxVerbBytes, 128},
		"ActionMaxAuthorBytes":           {ActionMaxAuthorBytes, 1 << 20},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %d, want %d", name, c[0], c[1])
		}
	}
}
