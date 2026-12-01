package pca

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPartD2KillUnitTagWithoutExponent(t *testing.T) {
	g := ActionUnitTagOf(map[string]any{"kind": "money", "ccy": "EUR"})
	if _, has := g["exponent"]; has || len(g) != 2 || g["currency"] != "EUR" {
		t.Fatalf("a money unit without an exponent has no exponent member: %v", g)
	}
}

func TestPartD2KillSessionStoreLocksAndUnlocks(t *testing.T) {
	s := NewMemoryIntentSessionStore()
	var inside, overlaps int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.WithSession("same", func(tx SessionTx) error {
				if atomic.AddInt32(&inside, 1) != 1 {
					atomic.AddInt32(&overlaps, 1)
				}
				time.Sleep(5 * time.Millisecond)
				atomic.AddInt32(&inside, -1)
				return nil
			})
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("WithSession did not release the session lock")
	}
	if overlaps != 0 {
		t.Fatalf("two callers were inside one session at once: %d", overlaps)
	}
}

func TestPartD2KillSessionStoreOperationsReleaseTheirLock(t *testing.T) {
	s := NewMemoryIntentSessionStore()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.WithSession("s", func(tx SessionTx) error {
			for i := 0; i < 2; i++ { // each call twice: a leaked mutex would deadlock the second
				if ev, err := tx.Events(); err != nil || len(ev) != 0 {
					t.Errorf("events: %v %v", ev, err)
				}
				if ok, err := tx.SetStatus("missing", "committed"); ok || err != nil {
					t.Errorf("an unknown id is not found: %v %v", ok, err)
				}
			}
			if err := tx.Append(map[string]any{"id": "e1"}); err != nil {
				t.Errorf("append: %v", err)
			}
			if ev, _ := tx.Events(); len(ev) != 1 {
				t.Errorf("events after append: %v", ev)
			}
			return nil
		})
		for i := 0; i < 2; i++ {
			if len(s.Snapshot("s")) != 1 {
				t.Errorf("snapshot")
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a store operation kept its mutex locked")
	}
}

func TestPartD2KillBondAccountOffGridAndErrors(t *testing.T) {
	b := NewInMemoryBondAccount(map[string]float64{"a": 1})
	for i := 0; i < 2; i++ { // twice: BalanceOf must release its lock
		if b.BalanceOf("a") != 1 {
			t.Fatal("balance")
		}
	}
	x, one := 1e-7, 1.0 // off the micro grid: the floating-point path
	if err := b.Debit("a", x); err != nil || b.BalanceOf("a") != one-x {
		t.Fatalf("debit off the grid: %v %v", err, b.BalanceOf("a"))
	}
	if err := b.Credit("a", x); err != nil || b.BalanceOf("a") != (one-x)+x {
		t.Fatalf("credit off the grid: %v %v", err, b.BalanceOf("a"))
	}
	if err := b.Credit("a", -1); err == nil || err.Error() != "credit: invalid amount" {
		t.Fatalf("a negative credit must be refused: %v", err)
	}
	if err := b.Debit("a", -1); err == nil || err.Error() != "debit: invalid amount" {
		t.Fatalf("a negative debit must be refused: %v", err)
	}
}
