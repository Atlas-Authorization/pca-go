package pca

import (
	"runtime"
	"testing"
	"weak"
)

// n5xDeadWeak allocates the referent in its own frame, so no stack slot of the caller keeps it reachable.
//
//go:noinline
func n5xDeadWeak() weak.Pointer[byte] {
	b := new([4096]byte)
	return weak.Make(&b[0])
}

func n5xDeadEntries(t *testing.T, n int) []weak.Pointer[byte] {
	t.Helper()
	ws := make([]weak.Pointer[byte], n)
	for i := range ws {
		ws[i] = n5xDeadWeak()
	}
	for cycle := 0; cycle < 10; cycle++ {
		runtime.GC()
		live := 0
		for _, w := range ws {
			if w.Value() != nil {
				live++
			}
		}
		if live == 0 {
			return ws
		}
	}
	t.Fatalf("weak targets still reachable after 10 GC cycles")
	return ws
}

// The table prunes entries of collected maps once it reaches 1024 entries, and not before.
func TestN5xKeyOrderPruneThreshold(t *testing.T) {
	ws := n5xDeadEntries(t, 1024)
	tb := &keyOrderTable{}
	tb.Store(1, &keyOrderEntry{id: 1, of: ws[0]})
	if len(tb.m) != 1 || tb.limit != 1024 {
		t.Fatalf("after one store: %d entries, limit %d", len(tb.m), tb.limit)
	}
	for i := 1; i < 1023; i++ {
		tb.Store(uintptr(i+1), &keyOrderEntry{id: uint64(i + 1), of: ws[i]})
	}
	if len(tb.m) != 1023 {
		t.Fatalf("below the threshold nothing is pruned: %d entries", len(tb.m))
	}
	tb.Store(1024, &keyOrderEntry{id: 1024, of: ws[1023]})
	if len(tb.m) != 0 {
		t.Fatalf("at 1024 entries the dead ones are pruned: %d entries", len(tb.m))
	}
	if tb.limit != 1024 {
		t.Fatalf("the limit never falls below 1024: %d", tb.limit)
	}
}

// After a prune the next one waits until the table has doubled.
func TestN5xKeyOrderLimitDoubles(t *testing.T) {
	tb := &keyOrderTable{}
	for i := 0; i < 1024; i++ {
		tb.Store(uintptr(i+1), &keyOrderEntry{id: uint64(i + 1)}) // hand-built entries are never pruned
	}
	if len(tb.m) != 1024 || tb.limit != 2048 {
		t.Fatalf("%d entries, limit %d", len(tb.m), tb.limit)
	}
}

// A nil map has no address, so it never matches an entry stored at address zero.
func TestN5xKeyOrderOfNilMap(t *testing.T) {
	keyOrders.Store(0, &keyOrderEntry{id: 1 << 62, keys: []string{"a", "b"}})
	defer keyOrders.Delete(0)
	if e, ok := keyOrderOf(nil); ok || e != nil {
		t.Fatalf("a nil map has no entry: %v", e)
	}
}
