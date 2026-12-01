package pca

import (
	"bytes"
	"testing"
)

func TestN2xSbxSLEBBoundaries(t *testing.T) {
	cases := []struct {
		n    int64
		want []byte
	}{
		{1, []byte{0x01}},
		{63, []byte{0x3F}},
		{64, []byte{0xC0, 0x00}},
		{-64, []byte{0x40}},
		{-65, []byte{0xBF, 0x7F}},
	}
	for _, c := range cases {
		if got := sbxSLEB(c.n); !bytes.Equal(got, c.want) {
			t.Errorf("%d: got % x want % x", c.n, got, c.want)
		}
	}
}

func TestN2xSbxIntDefault(t *testing.T) {
	if got := sbxInt("x", 7); got != 7 {
		t.Fatalf("a non-integer takes the default, got %d", got)
	}
	if got := sbxInt(3.0, 7); got != 3 {
		t.Fatalf("got %d", got)
	}
}

func TestN2xBuildToolNonIntegerMemoryMinIsZero(t *testing.T) {
	m := BuildTool(map[string]any{"memory": map[string]any{"min": "x"}})
	if !bytes.Contains(m, []byte{5, 3, 1, 0, 0}) {
		t.Fatalf("memory section not [min 0, no max]: % x", m)
	}
	m = BuildTool(map[string]any{"memory": map[string]any{"min": "x", "max": 4.0}})
	if !bytes.Contains(m, []byte{5, 4, 1, 1, 0, 4}) {
		t.Fatalf("memory section not [min 0, max 4]: % x", m)
	}
}
