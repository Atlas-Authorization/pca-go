package pca

import "testing"

func TestK6xApiConstsWireLimits(t *testing.T) {
	for name, c := range map[string][2]int{
		"WebbotauthDefaultExpiresSec":  {WebbotauthDefaultExpiresSec, 300},
		"RatchetMaxRatchetDepth":       {RatchetMaxRatchetDepth, 20},
		"ActionMaxTitleBytes":          {ActionMaxTitleBytes, 120},
		"ActionRiskMax":                {ActionRiskMax, 3},
		"IntentMaxProfileObservations": {IntentMaxProfileObservations, 2000},
	} {
		if c[0] != c[1] {
			t.Fatalf("%s = %d, want %d", name, c[0], c[1])
		}
	}
}
