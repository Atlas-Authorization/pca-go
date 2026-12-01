package pcasigstore

import "testing"

// Every term of the GeneralizedTime real-date check must refuse on its own: a year below 100 (which Date.UTC maps to 19xx),
// and each component that time.Date would roll over.
func TestSigstoreKillGeneralizedTimeEachTerm(t *testing.T) {
	for _, s := range []string{"00990101000000Z", "00000101000000Z", "20260230000000Z", "20260001000000Z", "20260100000000Z", "20260101240000Z",
		"20260101006000Z", "20260101000060Z", "20260431000000Z"} {
		b := append([]byte{0x18, byte(len(s))}, s...)
		if !throws(func() { generalizedTime(b, tlvT{0x18, 0, 2, len(b)}) }) {
			t.Errorf("genTime %s accepted", s)
		}
	}
}
