package pca

import "testing"

// The cache key reads both bytes of every UTF-16 unit: units that differ only in bit 8 or bit 15 get different keys.
func TestM3xRegexCacheKeyUsesTheWholeUnit(t *testing.T) {
	base := regexCacheKey([]uint16{0x0000})
	for _, u := range []uint16{0x0100, 0x8000, 0x0001, 0x4000} {
		if regexCacheKey([]uint16{u}) == base {
			t.Errorf("unit %#04x collides with unit 0", u)
		}
	}
	if regexCacheKey([]uint16{0x0102}) == regexCacheKey([]uint16{0x0201}) {
		t.Error("byte order matters")
	}
}
