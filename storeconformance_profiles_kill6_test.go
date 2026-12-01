package pca

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// p4xNotices runs check on a healthy store (it must pass) and on a store with one defect (it must fail as a profile failure).
func p4xNotices[S any](t *testing.T, name string, check func(*ProfileHandle[S]), healthy, bad *ProfileHandle[S]) {
	t.Helper()
	check(healthy)
	func() {
		defer func() {
			r := recover()
			if r == nil {
				t.Errorf("%s: the check did not notice the defect", name)
			} else if _, ok := r.(profileFailure); !ok {
				t.Errorf("%s: %v", name, r)
			}
		}()
		check(bad)
	}()
}

func p4xLeaseHandle(fault func(s *n6uLeaseStore)) *ProfileHandle[LeaseStore] {
	s := &n6uLeaseStore{memLease: &memLease{}}
	if fault != nil {
		fault(s)
	}
	return n6uLeaseHandle(s)
}

func TestP4xLeaseChecksCatchMoreFaults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check func(*ProfileHandle[LeaseStore])
		fault func(s *n6uLeaseStore)
	}{
		{"cas with no expected record succeeds over a lease", leaseWrongExpected, func(s *n6uLeaseStore) {
			s.cas = func(e, n map[string]any) (bool, error, bool) {
				return true, nil, e == nil && s.memLease.rec != nil && n["holder"] == "y" && fmt.Sprint(n["expiresAt"]) == "9"
			}
		}},
		{"takeover by b is refused", leaseTakeover, func(s *n6uLeaseStore) {
			s.cas = func(e, n map[string]any) (bool, error, bool) { return false, nil, n["holder"] == "b" }
		}},
		{"cas accepts a lower epoch of 1", leaseEpochDown, func(s *n6uLeaseStore) {
			s.cas = func(e, n map[string]any) (bool, error, bool) {
				return true, nil, n["holder"] == "z" && fmt.Sprint(n["epoch"]) == "1"
			}
		}},
	} {
		p4xNotices(t, tc.name, tc.check, p4xLeaseHandle(nil), p4xLeaseHandle(tc.fault))
	}
}

type p4xAnyLease struct{}

func (p4xAnyLease) Read() (map[string]any, error)         { return nil, nil }
func (p4xAnyLease) Now() (float64, error)                 { return 1000, nil }
func (p4xAnyLease) Cas(_, _ map[string]any) (bool, error) { return true, nil }

func TestP4xLeaseRaceNamesTheNumberOfWinners(t *testing.T) {
	if m := profPanics(t, func() { leaseRace(n6uLeaseHandle(p4xAnyLease{})) }); m != "expected 1, got 8" {
		t.Fatalf("%q", m)
	}
}

// A lease that expired 1 ms inside the 1000 ms skew window: no acquirer of the race may get as far as the cas.
type p4xHeldLease struct {
	mu  sync.Mutex
	cas int
}

func (s *p4xHeldLease) Read() (map[string]any, error) {
	return map[string]any{"holder": "x", "epoch": 1.0, "expiresAt": 100.0}, nil
}
func (s *p4xHeldLease) Now() (float64, error) { return 1099, nil }
func (s *p4xHeldLease) Cas(_, _ map[string]any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cas++
	return false, nil
}

func TestP4xLeaseRaceAcquirersUseTheFullSkew(t *testing.T) {
	s := &p4xHeldLease{}
	profPanics(t, func() { leaseRace(n6uLeaseHandle(s)) })
	if s.cas != 0 {
		t.Fatalf("%d acquirers got past the skew window", s.cas)
	}
}

func TestP4xLeaseWonAsksForTenMinutes(t *testing.T) {
	s := &n6tTtlLease{ttl: map[string]float64{}}
	profPanics(t, func() { leaseWon(s, "a") })
	if s.ttl["a"] != 600_000 {
		t.Fatalf("asked for %v ms", s.ttl["a"])
	}
}

func TestP4xLeaseSnapshotRefusesAnyNonFiniteClock(t *testing.T) {
	for _, now := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if c, n, err := leaseSnapshot(&fakeLease{now: now}); c != nil || n != 0 || err == nil || err.Error() != "corrupt lease state" {
			t.Fatalf("clock %v: %v %v %v", now, c, n, err)
		}
	}
}

func TestP4xReleaseIsStaleUnlessHolderEpochAndExpiryAllMatch(t *testing.T) {
	stale := map[string]any{"ok": false, "reason": "stale"}
	mk := func(holder string, epoch, exp float64) map[string]any {
		return map[string]any{"holder": holder, "epoch": epoch, "expiresAt": exp}
	}
	cases := []struct {
		name  string
		rec   map[string]any
		lease map[string]any
		ok    bool
	}{
		{"another holder at the same epoch", mk("a", 1, 500), mk("b", 1, 500), false},
		{"the same holder at another epoch", mk("a", 1, 500), mk("a", 2, 500), false},
		{"an already released lease", mk("a", 1, 0), mk("a", 1, 0), false},
		{"no lease at all", nil, mk("a", 1, 0), false},
		{"the holder at its epoch", mk("a", 1, 500), mk("a", 1, 500), true},
	}
	for _, tc := range cases {
		got := GuardianReleaseLease(&fakeLease{rec: tc.rec, now: 10, casOK: true}, tc.lease)
		if tc.ok {
			if got["ok"] != true {
				t.Fatalf("%s: %v", tc.name, got)
			}
		} else if !reflect.DeepEqual(got, stale) {
			t.Fatalf("%s: %v", tc.name, got)
		}
	}
}

// ---- ledger -------------------------------------------------------------------------------------------------------------

func p4xLedgerHandle(fault func(l *n6uLedger)) *ProfileHandle[LedgerStore] {
	l := &n6uLedger{LedgerStore: &memLedger{}}
	if fault != nil {
		fault(l)
	}
	return n6uLedgerHandle(l)
}

func p4xCpFault(when func(in LedgerStore, e int, cp map[string]any) bool, reply map[string]any) func(l *n6uLedger) {
	return func(l *n6uLedger) {
		l.cpApp = func(in LedgerStore, e int, cp map[string]any) (map[string]any, error) {
			if when(in, e, cp) {
				return reply, nil
			}
			return in.AppendCheckpoint(e, cp)
		}
	}
}

func p4xAppFault(when func(e int, c []string) bool, reply map[string]any) func(l *n6uLedger) {
	return func(l *n6uLedger) {
		l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
			if when(e, c) {
				return reply, nil
			}
			return in.Append(e, c)
		}
	}
}

func p4xReadFault(when func(from, to int) bool, got []string) func(l *n6uLedger) {
	return func(l *n6uLedger) {
		l.read = func(in LedgerStore, from, to int) ([]string, error) {
			if when(from, to) {
				return got, nil
			}
			return in.Read(from, to)
		}
	}
}

func p4xCpSize(cp map[string]any) string {
	if cp == nil {
		return ""
	}
	sth, _ := cp["sth"].(map[string]any)
	return fmt.Sprint(sth["size"])
}

func TestP4xLedgerChecksCatchMoreFaults(t *testing.T) {
	appended := map[string]any{"outcome": "appended", "size": 9}
	cpAppended := map[string]any{"outcome": "appended", "count": 1}
	for _, tc := range []struct {
		name  string
		check func(*ProfileHandle[LedgerStore])
		fault func(l *n6uLedger)
	}{
		{"an empty read at the end", ledNextPosition, p4xReadFault(func(f, to int) bool { return f == 3 && to == 3 }, []string{"x"})},
		{"expected 5 with the ninth commit", ledConflict, p4xAppFault(func(e int, c []string) bool { return e == 5 && len(c) == 1 && c[0] == ledCm(9) }, appended)},
		{"the log after the conflicts", ledConflict, p4xReadFault(func(f, to int) bool { return true }, []string{"x"})},
		{"a replay from position 1", ledReplay, p4xAppFault(func(e int, c []string) bool { return e == 1 && len(c) == 2 }, map[string]any{"outcome": "conflict", "size": 3})},
		{"a diverging replay from 0", ledReplay, p4xAppFault(func(e int, c []string) bool { return e == 0 && len(c) == 2 && c[1] == "other" }, appended)},
		{"a batch past the end", ledReplay, p4xAppFault(func(e int, c []string) bool { return e == 2 && len(c) == 2 && c[0] == ledCm(2) && c[1] == ledCm(3) }, appended)},
		{"a batch with an empty commit second", ledInvalid, func(l *n6uLedger) {
			l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
				if e == 1 && len(c) == 2 && c[0] == ledCm(1) && c[1] == "" {
					return appended, nil
				}
				return in.Append(e, c)
			}
		}},
		{"a read from -1", ledInvalid, p4xReadFault(func(f, to int) bool { return f == -1 && to == 1 }, []string{"x"})},
		{"a read backwards", ledInvalid, p4xReadFault(func(f, to int) bool { return f == 1 && to == 0 }, nil)},
		{"a winner that was not a racer", ledRaceOne, p4xReadFault(func(f, to int) bool { return to == 1 }, []string{ledCm(108)})},
		{"a winner below the racers", ledRaceOne, p4xReadFault(func(f, to int) bool { return to == 1 }, []string{ledCm(99)})},
		{"a batch of four at 5", ledBatch, p4xAppFault(func(e int, c []string) bool { return e == 5 && len(c) == 4 && c[0] == ledCm(10) }, appended)},
		{"the replay of the first checkpoint", ledCpCount, p4xCpFault(func(_ LedgerStore, e int, cp map[string]any) bool { return e == 0 && p4xCpSize(cp) == "2" }, cpAppended)},
		{"a checkpoint of size 2 at position 1", ledCpInside, p4xCpFault(func(_ LedgerStore, e int, cp map[string]any) bool { return e == 1 && p4xCpSize(cp) == "2" }, cpAppended)},
		{"another root at size 3", ledCpInside, p4xCpFault(func(_ LedgerStore, e int, cp map[string]any) bool {
			return e == 1 && p4xCpSize(cp) == "3" && fmt.Sprint(cp["sth"].(map[string]any)["root"]) == "other-root"
		}, cpAppended)},
		{"a nil checkpoint", ledCpInside, p4xCpFault(func(_ LedgerStore, e int, cp map[string]any) bool { return e == 2 && cp == nil }, cpAppended)},
	} {
		p4xNotices(t, tc.name, tc.check, p4xLedgerHandle(nil), p4xLedgerHandle(tc.fault))
	}
}

// A store that refuses a checkpoint exactly as long as the log, or every checkpoint on a long log, is not caught by these
// checks: they must keep the log a little longer than the sizes they present.
func TestP4xLedgerChecksKeepTheLogLongerThanTheirCheckpoints(t *testing.T) {
	sizeEqLog := p4xCpFault(func(in LedgerStore, _ int, cp map[string]any) bool {
		n, _ := in.Size()
		return cp != nil && p4xCpSize(cp) == fmt.Sprint(n)
	}, map[string]any{"outcome": "conflict", "count": 0})
	ledCpInside(p4xLedgerHandle(sizeEqLog))
	longLog := p4xCpFault(func(in LedgerStore, _ int, _ map[string]any) bool {
		n, _ := in.Size()
		return n >= 7
	}, map[string]any{"outcome": "conflict", "count": 0})
	ledCpRace(p4xLedgerHandle(longLog))
}

type p4xCountLedger struct {
	LedgerStore
	n *int32
}

func (l p4xCountLedger) Append(e int, c []string) (map[string]any, error) {
	atomic.AddInt32(l.n, 1)
	return l.LedgerStore.Append(e, c)
}

func TestP4xRaceRetryUsesEveryClient(t *testing.T) {
	base := &memLedger{}
	var counts [3]int32
	next := 0
	h := &ProfileHandle[LedgerStore]{Store: p4xCountLedger{base, &counts[0]}}
	h.Reopen = func() (LedgerStore, error) {
		next++
		return p4xCountLedger{base, &counts[next]}, nil
	}
	ledRaceRetry(h)
	for i := range counts {
		if atomic.LoadInt32(&counts[i]) == 0 {
			t.Fatalf("client %d never appended: %v", i, counts)
		}
	}
}

func TestP4xLedgerFixtures(t *testing.T) {
	if got := ledCm(1); got != "commit-1-"+strings.Repeat("x", 30) {
		t.Fatalf("%q", got)
	}
	if ts := ledCp(2)["sth"].(map[string]any)["timestamp"]; ts != 1 {
		t.Fatalf("timestamp %v", ts)
	}
	if r := ledRange(100, 108); len(r) != 8 || cap(r) != 8 {
		t.Fatalf("len %d cap %d", len(r), cap(r))
	}
}
