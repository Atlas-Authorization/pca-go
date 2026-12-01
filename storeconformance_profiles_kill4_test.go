package pca

import (
	"errors"
	"reflect"
	"sort"
	"sync"
	"testing"
)

// A store that sees every acquire (it is always empty and refuses every cas) and records the lifetime each holder asked for.
type n6tTtlLease struct {
	mu  sync.Mutex
	ttl map[string]float64
}

func (s *n6tTtlLease) Read() (map[string]any, error) { return nil, nil }
func (s *n6tTtlLease) Now() (float64, error)         { return 1000, nil }
func (s *n6tTtlLease) Cas(expected, next map[string]any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl[next["holder"].(string)] = next["expiresAt"].(float64) - 1000
	return false, nil
}

func TestN6tLeaseRaceAsksForTenMinutes(t *testing.T) {
	s := &n6tTtlLease{ttl: map[string]float64{}}
	func() {
		defer func() { _ = recover() }() // nobody wins, so the check itself fails: only the requests matter here
		leaseRace(n6uLeaseHandle(s))
	}()
	if len(s.ttl) != 8 {
		t.Fatalf("expected 8 acquires, saw %v", s.ttl)
	}
	for holder, ttl := range s.ttl {
		if ttl != 600_000 {
			t.Errorf("%s asked for %v ms", holder, ttl)
		}
	}
}

func TestN6tLedgerRaceOneCommitsAndWinner(t *testing.T) {
	var mu sync.Mutex
	var tried []string
	l := &n6uLedger{LedgerStore: &memLedger{}}
	l.app = func(in LedgerStore, e int, c []string) (map[string]any, error) {
		mu.Lock()
		tried = append(tried, c...)
		mu.Unlock()
		if c[0] != ledCm(100) { // only the first racer's commit may win
			return map[string]any{"outcome": "conflict", "size": 0}, nil
		}
		return in.Append(e, c)
	}
	ledRaceOne(n6uLedgerHandle(l))
	want := ledRange(100, 108)
	sort.Strings(tried)
	sort.Strings(want)
	if !reflect.DeepEqual(tried, want) {
		t.Fatalf("the racers must append commits 100..107, got %v", tried)
	}
}

func TestN6tLedgerCpRaceSizes(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	l := &n6uLedger{LedgerStore: &memLedger{}}
	l.cpApp = func(in LedgerStore, e int, cp map[string]any) (map[string]any, error) {
		mu.Lock()
		sizes = append(sizes, cp["sth"].(map[string]any)["size"].(int))
		mu.Unlock()
		return in.AppendCheckpoint(e, cp)
	}
	ledCpRace(n6uLedgerHandle(l))
	sort.Ints(sizes)
	if !reflect.DeepEqual(sizes, []int{2, 3, 4, 5}) {
		t.Fatalf("the four racers carry sizes 2, 3, 4 and 5: %v", sizes)
	}
}

// A store whose log came back torn (5 of 7 entries) but whose replay of the in-flight batch still succeeds: only the length check sees it.
type n6tTornLedger struct {
	mu     sync.Mutex
	healed bool
}

func (l *n6tTornLedger) n() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.healed {
		return 7
	}
	return 5
}

func (l *n6tTornLedger) Size() (int, error) { return l.n(), nil }
func (l *n6tTornLedger) Read(from, to int) ([]string, error) {
	if from < 0 || to < from || to > l.n() {
		return nil, errors.New("bad range")
	}
	return ledRange(from, to), nil
}
func (l *n6tTornLedger) Append(e int, c []string) (map[string]any, error) {
	l.mu.Lock()
	l.healed = true
	l.mu.Unlock()
	return map[string]any{"outcome": "replayed", "size": 7}, nil
}
func (l *n6tTornLedger) Checkpoints(from int) ([]map[string]any, error) {
	return []map[string]any{ledCp(2)}, nil
}
func (l *n6tTornLedger) CheckpointCount() (int, error) { return 1, nil }
func (l *n6tTornLedger) AppendCheckpoint(e int, cp map[string]any) (map[string]any, error) {
	return nil, errors.New("unused")
}

func TestN6tLedgerCrashRefusesATornLog(t *testing.T) {
	torn := &n6tTornLedger{}
	h := &ProfileHandle[LedgerStore]{Store: &memLedger{}, Crash: func() (LedgerStore, error) { return torn, nil }}
	if m := profPanics(t, func() { ledCrash(h) }); m != "log has 5 entries" {
		t.Fatalf("%q", m)
	}
}
