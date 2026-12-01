package pca

import (
	"crypto/sha256"
	"reflect"
	"testing"
)

func TestBuiltinKillSignBuiltinsUsesTheGivenRegistry(t *testing.T) {
	seed := sha256.Sum256([]byte("atlas-pca-conformance/builtin-kill"))
	core, err := ActionSignBuiltins("kid", seed[:], jsNumber(1700000000000), nil, nil)
	if err != nil || len(core) == 0 {
		t.Fatalf("core: %v", err)
	}
	// an explicit registry replaces the core one: with no traits known the defs cannot be confirmed the same way
	other, err := ActionSignBuiltins("kid", seed[:], jsNumber(1700000000000), Registry{}, nil)
	if err == nil && reflect.DeepEqual(core, other) {
		t.Fatal("the supplied registry was ignored")
	}
}
