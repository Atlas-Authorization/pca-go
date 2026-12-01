package pca

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
)

func TestP8xWriteFileOwnerOnlyOpenErrorReturned(t *testing.T) {
	p := filepath.Join(t.TempDir(), "no-such-dir", "f")
	if err := WriteFileOwnerOnly(p, []byte("x")); err == nil {
		t.Fatal("expected the open error")
	}
}

func TestP8xSignBuiltinsUsesGivenDefs(t *testing.T) {
	seed := sha256.Sum256([]byte("p8-builtin-defs"))
	all := ActionBuiltinDefs()
	if len(all) < 2 {
		t.Fatalf("builtin defs: %d", len(all))
	}
	out, err := ActionSignBuiltins("kid", seed[:], nil, nil, all[:1])
	if err != nil || len(out) != 1 {
		t.Fatalf("got %d, %v", len(out), err)
	}
}

func TestP8xEmptyAggregateStateIsZero(t *testing.T) {
	s := EmptyAggregateState()
	if s.SpentMicro != 0 || s.Queries != 0 || s.Answered == nil || len(s.Answered) != 0 {
		t.Fatalf("%+v", s)
	}
}
