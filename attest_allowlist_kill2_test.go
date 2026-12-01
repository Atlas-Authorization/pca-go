package pca

import "testing"

// A bad driver version returns the empty string with the error, never a partial value.
func TestN6yDriverVersionSlotHexInvalidReturnsEmpty(t *testing.T) {
	for _, v := range []string{"", "not-a-version", "123456.123456.1.1"} {
		s, err := DriverVersionSlotHex(v)
		if err == nil || err.Error() != "invalid driver version" || s != "" {
			t.Errorf("%q: %q %v", v, s, err)
		}
	}
}
