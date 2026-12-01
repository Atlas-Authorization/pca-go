package pca

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- lease helpers and checks ---------------------------------------------------------------------------------------

func TestN6uLeaseNumAndValid(t *testing.T) {
	if f, ok := leaseNum(true); f != 0 || ok {
		t.Errorf("a bool is not a number: %v %v", f, ok)
	}
	if f, ok := leaseNum(5.0); f != 5 || !ok {
		t.Errorf("a number: %v %v", f, ok)
	}
	for _, v := range []any{"x", nil, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := leaseNum(v); ok {
			t.Errorf("%v is not a finite number", v)
		}
	}
	rec := func(epoch any) bool { return leaseValid(map[string]any{"holder": "a", "epoch": epoch, "expiresAt": 0.0}) }
	for epoch, want := range map[float64]bool{0: false, 1: true, 1.5: false, 9007199254740991: true, 9007199254740992: false} {
		if got := rec(epoch); got != want {
			t.Errorf("epoch %v: %v", epoch, got)
		}
	}
}

type n6uLeaseStore struct {
	*memLease
	hideRead    bool // reads return nothing once a lease exists
	nowAtExpiry bool // the clock reads exactly the lease expiry once a lease exists
	cas         func(expected, next map[string]any) (ok bool, err error, handled bool)
}

func (s *n6uLeaseStore) Read() (map[string]any, error) {
	if s.hideRead && s.memLease.rec != nil {
		return nil, nil
	}
	return s.memLease.Read()
}

func (s *n6uLeaseStore) Now() (float64, error) {
	if s.nowAtExpiry {
		if s.memLease.rec != nil {
			return jsF(s.memLease.rec["expiresAt"]), nil
		}
		return 1000, nil
	}
	return s.memLease.Now()
}

func (s *n6uLeaseStore) Cas(expected, next map[string]any) (bool, error) {
	if s.cas != nil {
		if ok, err, handled := s.cas(expected, next); handled {
			return ok, err
		}
	}
	return s.memLease.Cas(expected, next)
}

func n6uLeaseHandle(s LeaseStore) *ProfileHandle[LeaseStore] {
	return &ProfileHandle[LeaseStore]{Store: s, Reopen: func() (LeaseStore, error) { return s, nil }}
}

func TestN6uLeaseChecksCatchFaults(t *testing.T) {
	cases := []struct {
		name   string
		check  func(h *ProfileHandle[LeaseStore])
		fault  func(s *n6uLeaseStore)
		passes bool // the defect is not one the check can see: it must still pass
	}{
		{"first lease is readable back", leaseFirst, func(s *n6uLeaseStore) { s.hideRead = true }, false},
		{"first lease expires after the clock", leaseFirst, func(s *n6uLeaseStore) { s.nowAtExpiry = true }, false},
		{"cas accepts a record with epoch 1", leaseWrongExpected, func(s *n6uLeaseStore) {
			s.cas = func(e, n map[string]any) (bool, error, bool) {
				return true, nil, e != nil && fmt.Sprint(e["epoch"]) == "1" && fmt.Sprint(n["epoch"]) == "2" && n["holder"] == "y"
			}
		}, false},
		{"cas accepts a record expiring at 9", leaseWrongExpected, func(s *n6uLeaseStore) {
			s.cas = func(e, n map[string]any) (bool, error, bool) {
				return true, nil, e != nil && fmt.Sprint(n["expiresAt"]) == "9" && n["holder"] == "y"
			}
		}, false},
		// an error alongside a true result is a refusal: the check must treat it as one
		{"cas reports an error with a true result", leaseEpochDown, func(s *n6uLeaseStore) {
			s.cas = func(e, n map[string]any) (bool, error, bool) {
				return true, errors.New("io"), e != nil && n["holder"] == "z"
			}
		}, true},
	}
	for _, c := range cases {
		c.check(n6uLeaseHandle(&n6uLeaseStore{memLease: &memLease{}}))
		bad := &n6uLeaseStore{memLease: &memLease{}}
		c.fault(bad)
		if c.passes {
			c.check(n6uLeaseHandle(bad))
			continue
		}
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("%s: the check did not notice the defect", c.name)
				} else if _, ok := r.(profileFailure); !ok {
					t.Errorf("%s: %v", c.name, r)
				}
			}()
			c.check(n6uLeaseHandle(bad))
		}()
	}
}

// A lease that expired 999 ms ago is still inside the 1000 ms skew window, so the helper's acquire is refused.
func TestN6uLeaseWonUsesTheFullSkew(t *testing.T) {
	f := &fakeLease{rec: map[string]any{"holder": "x", "epoch": 1.0, "expiresAt": 100.0}, now: 1099, casOK: true}
	if m := profPanics(t, func() { leaseWon(f, "a") }); m != "acquire for a failed: held" {
		t.Fatalf("%q", m)
	}
}

// ---- ledger checks against stores with one defect -------------------------------------------------------------------

type n6uLedger struct {
	LedgerStore
	size  func(in LedgerStore) (int, error)
	read  func(in LedgerStore, from, to int) ([]string, error)
	count func(in LedgerStore) (int, error)
	cps   func(in LedgerStore, from int) ([]map[string]any, error)
	app   func(in LedgerStore, e int, c []string) (map[string]any, error)
	cpApp func(in LedgerStore, e int, cp map[string]any) (map[string]any, error)
}

func (l *n6uLedger) Size() (int, error) {
	if l.size != nil {
		return l.size(l.LedgerStore)
	}
	return l.LedgerStore.Size()
}

func (l *n6uLedger) Read(from, to int) ([]string, error) {
	if l.read != nil {
		return l.read(l.LedgerStore, from, to)
	}
	return l.LedgerStore.Read(from, to)
}

func (l *n6uLedger) CheckpointCount() (int, error) {
	if l.count != nil {
		return l.count(l.LedgerStore)
	}
	return l.LedgerStore.CheckpointCount()
}

func (l *n6uLedger) Checkpoints(from int) ([]map[string]any, error) {
	if l.cps != nil {
		return l.cps(l.LedgerStore, from)
	}
	return l.LedgerStore.Checkpoints(from)
}

func (l *n6uLedger) Append(e int, c []string) (map[string]any, error) {
	if l.app != nil {
		return l.app(l.LedgerStore, e, c)
	}
	return l.LedgerStore.Append(e, c)
}

func (l *n6uLedger) AppendCheckpoint(e int, cp map[string]any) (map[string]any, error) {
	if l.cpApp != nil {
		return l.cpApp(l.LedgerStore, e, cp)
	}
	return l.LedgerStore.AppendCheckpoint(e, cp)
}

func n6uLedgerHandle(l LedgerStore) *ProfileHandle[LedgerStore] {
	return &ProfileHandle[LedgerStore]{Store: l, Reopen: func() (LedgerStore, error) { return l, nil }}
}

func n6uWrongRead(l *n6uLedger, when func(from, to int) bool) {
	l.read = func(in LedgerStore, from, to int) ([]string, error) {
		got, err := in.Read(from, to)
		if err == nil && when(from, to) {
			got = append(got, "x")
		}
		return got, err
	}
}

func n6uWrongApp(l *n6uLedger, when func(e int, c []string, got map[string]any) bool, reply map[string]any) {
	l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
		got, err := in.Append(e, c)
		if err == nil && when(e, c, got) {
			return reply, nil
		}
		return got, err
	}
}

func n6uWrongCpApp(l *n6uLedger, when func(e int, size, root string) bool) {
	l.cpApp = func(in LedgerStore, e int, cp map[string]any) (map[string]any, error) {
		got, err := in.AppendCheckpoint(e, cp)
		if err != nil || cp == nil {
			return got, err
		}
		sth, _ := cp["sth"].(map[string]any)
		if when(e, fmt.Sprint(sth["size"]), fmt.Sprint(sth["root"])) {
			return map[string]any{"outcome": "appended", "count": 1}, nil
		}
		return got, err
	}
}

func n6uPlusOneCount(l *n6uLedger) {
	l.count = func(in LedgerStore) (int, error) { n, err := in.CheckpointCount(); return n + 1, err }
}

func TestN6uLedgerChecksCatchFaults(t *testing.T) {
	all := func(int, int) bool { return true }
	cases := []struct {
		name  string
		check func(h *ProfileHandle[LedgerStore])
		fault func(l *n6uLedger)
	}{
		{"empty: checkpoint count", ledEmpty, n6uPlusOneCount},
		{"next position: read of the whole log", ledNextPosition, func(l *n6uLedger) { n6uWrongRead(l, func(f, to int) bool { return f == 0 && to == 3 }) }},
		{"conflict: expected 5", ledConflict, func(l *n6uLedger) {
			n6uWrongApp(l, func(e int, c []string, _ map[string]any) bool { return e == 5 }, map[string]any{"outcome": "odd", "size": 3})
		}},
		{"conflict: expected 2 with the ninth commit", ledConflict, func(l *n6uLedger) {
			n6uWrongApp(l, func(e int, c []string, _ map[string]any) bool { return e == 2 && len(c) == 1 && c[0] == ledCm(9) }, map[string]any{"outcome": "appended", "size": 4})
		}},
		{"replay: the first replay", ledReplay, func(l *n6uLedger) {
			n6uWrongApp(l, func(e int, c []string, got map[string]any) bool { return e == 0 && got["outcome"] == "replayed" }, map[string]any{"outcome": "conflict", "size": 3})
		}},
		{"replay: the final log", ledReplay, func(l *n6uLedger) { n6uWrongRead(l, all) }},
		{"invalid: negative expected with the first commit", ledInvalid, func(l *n6uLedger) {
			l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
				if e == -1 && len(c) == 1 && c[0] == ledCm(1) {
					return map[string]any{"outcome": "appended", "size": 2}, nil
				}
				return in.Append(e, c)
			}
		}},
		{"invalid: a read past the end", ledInvalid, func(l *n6uLedger) {
			l.read = func(in LedgerStore, from, to int) ([]string, error) {
				if from == 0 && to == 2 {
					return []string{"a", "b"}, nil
				}
				return in.Read(from, to)
			}
		}},
		{"retry race: extra entry", ledRaceRetry, func(l *n6uLedger) { n6uWrongRead(l, all) }},
		{"batch: log after a conflicting batch", ledBatch, func(l *n6uLedger) { n6uWrongRead(l, func(f, to int) bool { return to == 2 }) }},
		{"batch: log after the landed batch", ledBatch, func(l *n6uLedger) { n6uWrongRead(l, func(f, to int) bool { return to == 6 }) }},
		{"count: another checkpoint at the first position", ledCpCount, func(l *n6uLedger) {
			n6uWrongCpApp(l, func(e int, size, _ string) bool { return e == 0 && size == "3" })
		}},
		{"count: a checkpoint beyond the count", ledCpCount, func(l *n6uLedger) {
			n6uWrongCpApp(l, func(e int, size, _ string) bool { return e == 2 && size == "3" })
		}},
		{"count: the final count", ledCpCount, n6uPlusOneCount},
		{"inside: a checkpoint beyond the log", ledCpInside, func(l *n6uLedger) {
			n6uWrongCpApp(l, func(e int, size, _ string) bool { return e == 0 && size == "5" })
		}},
		{"inside: a different root at equal size", ledCpInside, func(l *n6uLedger) {
			n6uWrongCpApp(l, func(e int, _, root string) bool { return e == 1 && root == "other-root" })
		}},
		{"checkpoint race: the final count", ledCpRace, n6uPlusOneCount},
		{"snapshots: a read returns the store's own slice", ledSnapshots, func(l *n6uLedger) {
			var alias []string
			l.read = func(in LedgerStore, from, to int) ([]string, error) {
				got, err := in.Read(from, to)
				if err != nil || to != 3 {
					return got, err
				}
				if alias == nil {
					alias = got
				}
				return alias, nil
			}
		}},
		{"snapshots: checkpoints returns the store's own maps", ledSnapshots, func(l *n6uLedger) {
			var alias []map[string]any
			l.cps = func(in LedgerStore, from int) ([]map[string]any, error) {
				got, err := in.Checkpoints(from)
				if err != nil {
					return got, err
				}
				if alias == nil {
					alias = got
				}
				return alias, nil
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

// A writer that is told "conflict" retries until its commit is in: every position is used once.
func TestN6uLedgerRetryAfterAConflict(t *testing.T) {
	var first int32
	l := &n6uLedger{LedgerStore: &memLedger{}}
	l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
		if atomic.AddInt32(&first, 1) == 1 {
			return map[string]any{"outcome": "conflict", "size": e}, nil
		}
		return in.Append(e, c)
	}
	ledRaceRetry(n6uLedgerHandle(l))
}

// ---- the crash check ------------------------------------------------------------------------------------------------

type n6uCrashLedger struct {
	LedgerStore
	mu      sync.Mutex
	calls   []int
	commits [][]string
	drop    bool // the second append (the one in flight at the crash) is lost
	garble  int  // the nth read comes back with its first entry wrong (0: never)
	noCps   bool
	reads   int
}

func (c *n6uCrashLedger) Append(e int, commits []string) (map[string]any, error) {
	c.mu.Lock()
	n := len(c.calls)
	c.mu.Unlock()
	var r map[string]any
	var err error
	if c.drop && n == 1 {
		r = map[string]any{"outcome": "conflict", "size": 3}
	} else {
		r, err = c.LedgerStore.Append(e, commits)
	}
	c.mu.Lock()
	c.calls = append(c.calls, e)
	c.commits = append(c.commits, append([]string{}, commits...))
	c.mu.Unlock()
	return r, err
}

func (c *n6uCrashLedger) Read(from, to int) ([]string, error) {
	got, err := c.LedgerStore.Read(from, to)
	c.mu.Lock()
	c.reads++
	hit := c.garble > 0 && c.reads == c.garble
	c.mu.Unlock()
	if hit && len(got) > 0 {
		got[0] = "garbage"
	}
	return got, err
}

func (c *n6uCrashLedger) Checkpoints(from int) ([]map[string]any, error) {
	if c.noCps {
		return []map[string]any{}, nil
	}
	return c.LedgerStore.Checkpoints(from)
}

func (c *n6uCrashLedger) crash() (LedgerStore, error) {
	for i := 0; i < 2000; i++ { // wait for the append that was left running
		c.mu.Lock()
		n := len(c.calls)
		c.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return c, nil
}

func TestN6uLedgerCrashCheck(t *testing.T) {
	run := func(c *n6uCrashLedger) {
		ledCrash(&ProfileHandle[LedgerStore]{Store: c, Crash: c.crash})
	}
	for _, drop := range []bool{false, true} {
		c := &n6uCrashLedger{LedgerStore: &memLedger{}, drop: drop}
		run(c)
		if len(c.calls) < 2 || c.calls[1] != 3 || !reflect.DeepEqual(c.commits[1], ledRange(3, 7)) {
			t.Errorf("drop=%v: the append left running at the crash is expected 3 with commits 3..6: %v %v", drop, c.calls, c.commits)
		}
	}
	for name, mk := range map[string]func() *n6uCrashLedger{
		"first read garbled":  func() *n6uCrashLedger { return &n6uCrashLedger{LedgerStore: &memLedger{}, garble: 1} },
		"second read garbled": func() *n6uCrashLedger { return &n6uCrashLedger{LedgerStore: &memLedger{}, garble: 2} },
		"checkpoints lost":    func() *n6uCrashLedger { return &n6uCrashLedger{LedgerStore: &memLedger{}, noCps: true} },
	} {
		c := mk()
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("%s: the crash check did not notice", name)
				} else if _, ok := r.(profileFailure); !ok {
					t.Errorf("%s: %v", name, r)
				}
			}()
			run(c)
		}()
	}
}
