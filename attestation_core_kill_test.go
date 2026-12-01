package pca

import (
	"strings"
	"testing"
)

func TestAttestationCoreKillNonceStoreOptions(t *testing.T) {
	if _, err := NewMemoryNonceStore(1, MemoryNonceStoreOptions{RetentionMs: -1}); err == nil || !strings.Contains(err.Error(), "retentionMs must be a positive integer") {
		t.Errorf("negative retention: %v", err)
	}
	s, err := NewMemoryNonceStore(2, MemoryNonceStoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// the default clock is the wall clock: a fresh nonce is accepted once
	if !s.Consume("n") || s.Consume("n") {
		t.Error("default clock: first use accepted, replay refused")
	}
}

func TestAttestationCoreKillNonceStoreAgeOut(t *testing.T) {
	var now int64
	s, err := NewMemoryNonceStore(2, MemoryNonceStoreOptions{RetentionMs: 10, Now: func() int64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	now = 0
	if !s.Consume("a") {
		t.Fatal("a")
	}
	now = 1
	if !s.Consume("b") {
		t.Fatal("b")
	}
	// "a" aged out and is new again; its old slot must leave the insertion order
	now = 20
	if !s.Consume("a") {
		t.Fatal("aged-out a is new again")
	}
	// "b" has aged out too, so a full store makes room for c from it, while the fresh a stays retained
	now = 25
	if !s.Consume("c") {
		t.Fatal("room must be made from the aged-out b")
	}
	if s.Consume("a") {
		t.Error("a is still retained")
	}
}

func TestAttestationCoreKillNonceAgeBoundary(t *testing.T) {
	issued := 100.0
	if got := nonceAgeReason(&issued, 100, 0, 1000); got != "" {
		t.Errorf("a nonce issued exactly now is not from the future: %q", got)
	}
	if got := nonceAgeReason(&issued, 99, 0, 1000); got != "nonce issued in the future" {
		t.Errorf("%q", got)
	}
}
