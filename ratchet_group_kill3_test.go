package pca

import "testing"

func TestK3xRDecodePointRefusesNonStringsAndBadEncodings(t *testing.T) {
	const want = "decodePoint: not a canonical 32-byte base64url string"
	for name, v := range map[string]any{"number": 5.0, "nil": nil, "short": "AAAA", "padded": "AAAA=", "empty": ""} {
		if p, err := rDecodePoint(v); err == nil || p != nil || err.Error() != want {
			t.Errorf("%s: %v %v", name, p, err)
		}
	}
}
