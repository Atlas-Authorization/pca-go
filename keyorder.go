package pca

import (
	"reflect"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"weak"
)

// Key order of parsed JSON objects. A Go map has no insertion order, but the reference (JavaScript) reports the FIRST of several
// simultaneous violations of an object in `Object.keys` order. The package's own parsers (StrictParse, ParseJSON,
// ParseJSONLenient) therefore record the text order of every object with two or more members in a side table keyed by the map's
// identity. Each entry holds a weak pointer to its map, so an entry can never be taken for a newer map at a recycled address, and
// entries of collected maps are dropped by the caller's own goroutine once the table has doubled (no runtime cleanup goroutine
// mutates the table). A map that did not come from these parsers (or was changed afterwards) has no usable entry and its keys
// are taken in sorted order. jsKeys applies JavaScript's rule on top: canonical array-index keys first, ascending.

type keyOrderEntry struct {
	id   uint64
	keys []string
	of   weak.Pointer[byte] // the map this order belongs to; the zero value (a hand-built entry) is never pruned
}

// keyOrderTable is a mutex-guarded map from a map's address to its entry.
type keyOrderTable struct {
	mu    sync.RWMutex
	m     map[uintptr]*keyOrderEntry
	limit int // prune when the table reaches this size
}

var (
	keyOrders   keyOrderTable
	keyOrderSeq atomic.Uint64
)

const keyOrderMinPrune = 1024

func (t *keyOrderTable) Load(addr uintptr) (any, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	e, ok := t.m[addr]
	if !ok {
		return nil, false
	}
	return e, true
}

func (t *keyOrderTable) Store(addr uintptr, e *keyOrderEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[uintptr]*keyOrderEntry{}
	}
	t.m[addr] = e
	if t.limit == 0 {
		t.limit = keyOrderMinPrune
	}
	if len(t.m) >= t.limit {
		t.pruneLocked()
		t.limit = max(keyOrderMinPrune, 2*len(t.m))
	}
}

func (t *keyOrderTable) Delete(addr uintptr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, addr)
}

// prune drops the entries of collected maps.
func (t *keyOrderTable) prune() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked()
}

func (t *keyOrderTable) pruneLocked() {
	for addr, e := range t.m {
		if e.of != (weak.Pointer[byte]{}) && e.of.Value() == nil {
			delete(t.m, addr)
		}
	}
}

// keyOrderOf is the recorded entry of m itself, never one left at the same address by a collected map.
func keyOrderOf(m map[string]any) (*keyOrderEntry, bool) {
	p := reflect.ValueOf(m).UnsafePointer()
	if p == nil {
		return nil, false
	}
	v, ok := keyOrders.Load(uintptr(p))
	if !ok {
		return nil, false
	}
	e := v.(*keyOrderEntry)
	if e.of != (weak.Pointer[byte]{}) && e.of.Value() != (*byte)(p) {
		return nil, false
	}
	return e, true
}

// recordKeyOrder remembers the text order of m's members. Best effort: any failure only loses the order.
func recordKeyOrder(m map[string]any, keys []string) {
	if len(keys) < 2 {
		return
	}
	defer func() { _ = recover() }()
	keyOrderFault()
	p := reflect.ValueOf(m).UnsafePointer()
	if p == nil {
		return
	}
	keyOrders.Store(uintptr(p), &keyOrderEntry{id: keyOrderSeq.Add(1), keys: keys, of: weak.Make((*byte)(p))})
}

// keyOrderFault runs inside recordKeyOrder's recover; a no-op, a test seam that injects a fault there.
var keyOrderFault = func() {}

// jsArrayIndex reports whether k is a canonical array index (JavaScript orders such keys first, ascending).
func jsArrayIndex(k string) (uint64, bool) {
	if k == "0" {
		return 0, true
	}
	if k == "" || len(k) > 10 || k[0] == '0' {
		return 0, false
	}
	// base 10 ParseUint accepts digits only (no sign, no '_'): any other byte is ErrSyntax with n = 0, i.e. (0, false)
	n, err := strconv.ParseUint(k, 10, 64)
	return n, err == nil && n < 4294967295
}

// jsKeys is `Object.keys(m)` of the JSON value m was parsed from (see the note above).
func jsKeys(m map[string]any) []string {
	var keys []string
	if e, ok := keyOrderOf(m); ok {
		same := len(e.keys) == len(m)
		for _, k := range e.keys {
			if _, has := m[k]; !has {
				same = false
				break
			}
		}
		if same {
			keys = e.keys
		}
	}
	if keys == nil {
		keys = make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
	}
	idx := []string{}
	rest := []string{}
	for _, k := range keys {
		if _, ok := jsArrayIndex(k); ok {
			idx = append(idx, k)
		} else {
			rest = append(rest, k)
		}
	}
	sort.Slice(idx, func(i, j int) bool {
		a, _ := jsArrayIndex(idx[i])
		b, _ := jsArrayIndex(idx[j])
		return a < b
	})
	return append(idx, rest...)
}
