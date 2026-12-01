package pca

import (
	"bytes"
	"testing"
)

// The reference shifts int32 values: 2^31 encodes as the 32-bit minimum.
func TestSbxSLEBWrapsToInt32(t *testing.T) {
	if got, want := sbxSLEB(1<<31), []byte{0x80, 0x80, 0x80, 0x80, 0x78}; !bytes.Equal(got, want) {
		t.Fatalf("got % x want % x", got, want)
	}
}

// A memory max that is not an integer encodes as 0, not 1.
func TestBuildToolNonIntegerMemoryMaxIsZero(t *testing.T) {
	m := BuildTool(map[string]any{"memory": map[string]any{"min": 2.0, "max": "x"}})
	if !bytes.Contains(m, []byte{5, 4, 1, 1, 2, 0}) {
		t.Fatalf("memory section not [min 2, max 0]: % x", m)
	}
}

// An empty returns string means the default "last", like an absent one.
func TestBuildToolEmptyReturnsIsLast(t *testing.T) {
	calls := []any{map[string]any{"handle": 1.0, "ptr": 0.0, "cap": 4.0}}
	a := BuildTool(map[string]any{"calls": calls, "returns": ""})
	b := BuildTool(map[string]any{"calls": calls})
	if !bytes.Equal(a, b) {
		t.Fatalf("empty returns differs from absent: % x vs % x", a, b)
	}
}
