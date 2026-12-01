package pca

import (
	"errors"
	"testing"
)

// n3xRetryKV runs the update function twice, as an optimistic store that retries does, and keeps the last result.
type n3xRetryKV struct{ err error }

func (k n3xRetryKV) Get(string) ([]byte, bool, error) { return nil, false, nil }
func (k n3xRetryKV) Update(_ string, fn func([]byte) []byte) error {
	fn(nil)
	fn(nil)
	return k.err
}

func TestN3xKvTxnLastRunDecidesTheError(t *testing.T) {
	calls := 0
	err := storeKvTxn(n3xRetryKV{}, "k", func([]byte) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("first attempt failed")
		}
		return []byte("v"), nil
	})
	if err != nil {
		t.Fatalf("an earlier failed attempt must not leak: %v", err)
	}
	want := errors.New("last attempt failed")
	if err := storeKvTxn(n3xRetryKV{}, "k", func([]byte) ([]byte, error) { return nil, want }); err != want {
		t.Fatalf("%v", err)
	}
}

func TestN3xKvTxnReturnsTheStoreError(t *testing.T) {
	want := errors.New("store down")
	if err := storeKvTxn(n3xRetryKV{err: want}, "k", func([]byte) ([]byte, error) { return []byte("v"), nil }); err != want {
		t.Fatalf("%v", err)
	}
}

func TestN3xStoreSafeIntBoundary(t *testing.T) {
	if v, ok := storeSafeInt(9007199254740991.0); !ok || v != 9007199254740991 {
		t.Fatalf("max safe: %v %v", v, ok)
	}
	if v, ok := storeSafeInt(-9007199254740991.0); !ok || v != -9007199254740991 {
		t.Fatalf("min safe: %v %v", v, ok)
	}
	if _, ok := storeSafeInt(9007199254740992.0); ok {
		t.Fatal("2^53 is not safe")
	}
}
