package pca

import "testing"

func TestP7xKemDecodeRejectsAnInvalidFirstCharacter(t *testing.T) {
	for _, bad := range []string{"*AAA", "=AAA", " AAA", "+AAA"} {
		if b, err := kemDecode(bad); err == nil || err.Error() != "invalid base64url" || b != nil {
			t.Errorf("%q: %v %v", bad, b, err)
		}
	}
	if b, err := kemDecode("AAAA"); err != nil || len(b) != 3 {
		t.Errorf("control: %v %v", b, err)
	}
}
