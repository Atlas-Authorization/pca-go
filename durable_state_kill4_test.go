package pca

import "testing"

// A lock body that records no pid cannot be judged dead (on Windows a dead-pid check on pid 0 would say dead).
func TestN1tHolderDeadWithoutAPidIsNotDead(t *testing.T) {
	s := &DurableState{}
	if s.holderDead(&dsLockBody{hasHost: true, host: dsHostname()}, 0) {
		t.Fatal("a holder with no recorded pid must not be broken")
	}
	if s.holderDead(&dsLockBody{}, 0) {
		t.Fatal("an empty holder record must not be broken")
	}
}
