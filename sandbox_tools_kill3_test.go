package pca

import (
	"bytes"
	"testing"
)

func TestM6xSbxULEBBoundaries(t *testing.T) {
	for _, c := range []struct {
		n    int64
		want []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7F}},
		{128, []byte{0x80, 0x01}},
		{300, []byte{0xAC, 0x02}},
		{16384, []byte{0x80, 0x80, 0x01}},
	} {
		if got := sbxULEB(c.n); !bytes.Equal(got, c.want) {
			t.Errorf("%d: got % x want % x", c.n, got, c.want)
		}
	}
}

// A call with no handle, ptr or cap pushes three zero constants and calls import function 0.
func TestM6xBuildToolCallDefaultsAreZero(t *testing.T) {
	m := BuildTool(map[string]any{"calls": []any{map[string]any{}}})
	if !bytes.Contains(m, []byte{0x41, 0x00, 0x41, 0x00, 0x41, 0x00, 0x10, 0x00}) {
		t.Fatalf("call body without three zero defaults and function index 0: % x", m)
	}
}
