package pca

import (
	"errors"
	"testing"
)

type m1xFailAddStore struct{ *MemoryRevocationStore }

func (m1xFailAddStore) Add(RevocationEntry) error { return errors.New("m1x store full") }

func TestM1xRevokeNilInputIsRefused(t *testing.T) {
	reg := NewRevocationRegistry(NewMemoryRevocationStore())
	e, err := reg.Revoke(nil)
	if e != nil || err == nil || err.Error() != "revoke: input must be an object" {
		t.Fatalf("got %v %v", e, err)
	}
}

func TestM1xRevokeReturnsTheStoreError(t *testing.T) {
	reg := NewRevocationRegistry(m1xFailAddStore{NewMemoryRevocationStore()})
	e, err := reg.Revoke(map[string]any{"kind": "cap", "value": "c1"})
	if e != nil || err == nil || err.Error() != "m1x store full" {
		t.Fatalf("got %v %v", e, err)
	}
}
