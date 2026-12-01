package pca

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// A lease store that applies every cas whose next record has epoch 2, whatever the expected record is.
type k9xEpochTwoLease struct {
	mu  sync.Mutex
	rec map[string]any
}

func (s *k9xEpochTwoLease) Read() (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec, nil
}
func (s *k9xEpochTwoLease) Now() (float64, error) { return 1000, nil }
func (s *k9xEpochTwoLease) Cas(expected, next map[string]any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if profNorm(next["epoch"]) == float64(2) {
		s.rec = next
		return true, nil
	}
	return false, nil
}

func TestK9xLeaseEmptyNoticesAStoreThatStartsWithALease(t *testing.T) {
	f := &fakeLease{rec: map[string]any{"holder": "x", "epoch": 1, "expiresAt": 5}, now: 1}
	if m := profPanics(t, func() { leaseEmpty(n6uLeaseHandle(f)) }); m != `expected null, got {"epoch":1,"expiresAt":5,"holder":"x"}` {
		t.Fatalf("%q", m)
	}
}

func TestK9xLeaseWrongExpectedNoticesACasThatIgnoresExpected(t *testing.T) {
	if m := profPanics(t, func() { leaseWrongExpected(n6uLeaseHandle(&k9xEpochTwoLease{})) }); m != "expected false, got true" {
		t.Fatalf("%q", m)
	}
}

// Ledger checks against one-defect stores (the same method as the table of faults of the ledger checks).
func TestK9xLedgerChecksCatchMoreFaults(t *testing.T) {
	all := func(int, int) bool { return true }
	cases := []struct {
		name  string
		check func(h *ProfileHandle[LedgerStore])
		fault func(l *n6uLedger)
	}{
		{"replay: a partial overlap at position 2", ledReplay, func(l *n6uLedger) {
			n6uWrongApp(l, func(e int, c []string, _ map[string]any) bool { return e == 2 && len(c) == 2 && c[1] == ledCm(3) }, map[string]any{"outcome": "appended", "size": 4})
		}},
		{"invalid: an empty commit at position 1", ledInvalid, func(l *n6uLedger) {
			l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
				if e == 1 && len(c) == 1 && c[0] == "" {
					return map[string]any{"outcome": "appended", "size": 2}, nil
				}
				return in.Append(e, c)
			}
		}},
		{"exact: the stored log", ledExact, func(l *n6uLedger) { n6uWrongRead(l, all) }},
		{"race: the final log", ledRaceOne, func(l *n6uLedger) { n6uWrongRead(l, all) }},
		{"count: a store that refuses a batch of six", ledCpCount, func(l *n6uLedger) {
			l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
				if len(c) == 6 {
					return nil, errors.New("no")
				}
				return in.Append(e, c)
			}
		}},
		{"checkpoint race: a store that refuses a batch of six", ledCpRace, func(l *n6uLedger) {
			l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
				if len(c) == 6 {
					return nil, errors.New("no")
				}
				return in.Append(e, c)
			}
		}},
	}
	for _, c := range cases {
		c.check(n6uLedgerHandle(&n6uLedger{LedgerStore: &memLedger{}}))
		bad := &n6uLedger{LedgerStore: &memLedger{}}
		c.fault(bad)
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(profileFailure); !ok {
						t.Errorf("%s: %v", c.name, r)
					}
				} else {
					t.Errorf("%s: the check did not notice the defect", c.name)
				}
			}()
			c.check(n6uLedgerHandle(bad))
		}()
	}
}

// Racers that all report the same position are caught by the distinct-position check (its own message).
func TestK9xLedgerRaceRetryNoticesRepeatedPositions(t *testing.T) {
	var mu sync.Mutex
	var sizeCalls int32
	l := &n6uLedger{LedgerStore: &memLedger{}}
	l.size = func(in LedgerStore) (int, error) {
		if atomic.AddInt32(&sizeCalls, 1) <= 16 {
			return 0, nil
		}
		return in.Size()
	}
	l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		n, err := in.Size()
		if err != nil {
			return nil, err
		}
		return in.Append(n, c)
	}
	if m := profPanics(t, func() { ledRaceRetry(n6uLedgerHandle(l)) }); m != "expected 16, got 1" {
		t.Fatalf("%q", m)
	}
}

// The chained checkpoint of the count check names the root of the one before it.
func TestK9xLedgerCpCountChainsThePreviousRoot(t *testing.T) {
	var mu sync.Mutex
	prev := map[string]string{}
	l := &n6uLedger{LedgerStore: &memLedger{}}
	l.cpApp = func(in LedgerStore, e int, cp map[string]any) (map[string]any, error) {
		if sth, ok := cp["sth"].(map[string]any); ok {
			mu.Lock()
			prev[sth["root"].(string)], _ = sth["prev_root"].(string)
			mu.Unlock()
		}
		return in.AppendCheckpoint(e, cp)
	}
	ledCpCount(n6uLedgerHandle(l))
	if prev["root-5"] != "root-2" {
		t.Fatalf("prev_root of the second checkpoint: %q", prev["root-5"])
	}
}
