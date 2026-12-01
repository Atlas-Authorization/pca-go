package pca

import (
	"math"
	"math/big"
	"sync"
	"testing"
)

func TestP8xIntentStateDigestRecoversPanicToError(t *testing.T) {
	s, err := IntentStateDigest(make(chan int))
	if err == nil || s != "" {
		t.Fatalf("got %q %v", s, err)
	}
}

func TestP8xAdditiveShareZeroModulusRefused(t *testing.T) {
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	key := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	sh, err := AdditiveShareLatticeKey(key, 2, opt, ToyLatticeParams{Q: big.NewInt(0), Dim: 4}, func(q *big.Int) *big.Int { return big.NewInt(0) })
	if err == nil || sh != nil || err.Error() != "additiveShareLatticeKey: q must be positive" {
		t.Fatalf("got %v %v", sh, err)
	}
}

func TestP8xBondAmountBoundaries(t *testing.T) {
	b := NewInMemoryBondAccount(map[string]float64{"a": 5})
	if err := b.Credit("a", 0); err != nil {
		t.Fatalf("credit 0: %v", err)
	}
	if err := b.Debit("a", 0); err != nil {
		t.Fatalf("debit 0: %v", err)
	}
	for _, bad := range []float64{-1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if err := b.Credit("a", bad); err == nil || err.Error() != "credit: invalid amount" {
			t.Fatalf("credit %v: %v", bad, err)
		}
		if err := b.Debit("a", bad); err == nil || err.Error() != "debit: invalid amount" {
			t.Fatalf("debit %v: %v", bad, err)
		}
	}
	if got := b.BalanceOf("a"); got != 5 {
		t.Fatalf("balance %v", got)
	}
}

// One lock per session, created once: the lock seen inside a call is held, and the next call sees the same lock.
func TestP8xSessionLockIsExclusive(t *testing.T) {
	s := NewMemoryIntentSessionStore()
	lockOf := func() *sync.Mutex {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.locks["s"]
	}
	var first, second *sync.Mutex
	if err := s.WithSession("s", func(tx SessionTx) error {
		first = lockOf()
		if first == nil || first.TryLock() {
			t.Error("session lock is not held inside WithSession")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithSession("s", func(tx SessionTx) error {
		second = lockOf()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("a second call on the same session must reuse its lock")
	}
	if !first.TryLock() {
		t.Fatal("lock must be released after WithSession")
	}
	first.Unlock()
}

func TestP8xWorkerRewriteDeclinedIsRefused(t *testing.T) {
	o := gwWorkerKillOpts()
	called := false
	o.Next = func(r GatewayWorkerRequest) (any, error) { called = true; return r, nil }
	o.Rewrite = func(r GatewayWorkerRequest, drop []string) (GatewayWorkerRequest, bool) {
		return GatewayWorkerRequest{}, false
	}
	w, err := GatewayCloudflareWorker(o)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w(GatewayWorkerRequest{Method: "GET", URL: "http://h/x", Headers: map[string]string{"X-PCA-Forged": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("Next must not run when the rewrite is declined")
	}
	body, _ := out.(string)
	if body != `{"error":"forged-pca-header","reason":"inbound x-pca-* header cannot be removed"}` {
		t.Fatalf("got %v", out)
	}
}
