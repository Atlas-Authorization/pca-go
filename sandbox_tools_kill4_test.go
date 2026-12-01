package pca

import (
	"bytes"
	"testing"
)

func TestP4xSandboxLEBEncodings(t *testing.T) {
	if got := sbxULEB(16384); !bytes.Equal(got, []byte{0x80, 0x80, 0x01}) {
		t.Fatalf("uleb 16384: %x", got)
	}
	if got := sbxULEB(128); !bytes.Equal(got, []byte{0x80, 0x01}) {
		t.Fatalf("uleb 128: %x", got)
	}
	if got := sbxSLEB(1); !bytes.Equal(got, []byte{0x01}) {
		t.Fatalf("sleb 1: %x", got)
	}
	if got := sbxSLEB(63); !bytes.Equal(got, []byte{0x3f}) {
		t.Fatalf("sleb 63: %x", got)
	}
	if got := sbxSLEB(64); !bytes.Equal(got, []byte{0xc0, 0x00}) {
		t.Fatalf("sleb 64: %x", got)
	}
	if got := sbxSLEB(-1); !bytes.Equal(got, []byte{0x7f}) {
		t.Fatalf("sleb -1: %x", got)
	}
}
