package pca

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestN4vProcessesWithOneChild(t *testing.T) {
	d := &l7pDouble{t: t, lines: func(string) []pcaStateWorkerLine {
		return []pcaStateWorkerLine{{Counter: 1, Admitted: 1}, {Counter: 2, Admitted: 1}}
	}}
	got := l7pProcesses(t, 1, d.worker)
	if got.Status != "pass" || got.Note != "1 processes x 2 instances x 3 copies per round" || len(d.got()) != 1 {
		t.Fatalf("%+v with %d children", got, len(d.got()))
	}
}

func TestN4vProcessesStartAfterTheChildrenHadTimeToOpen(t *testing.T) {
	before := time.Now().UnixMilli()
	d := &l7pDouble{t: t, lines: l7pHealthyLines}
	l7pProcesses(t, 2, d.worker)
	cfgs := d.got()
	if len(cfgs) != 2 || cfgs[0].Origin < before+1500 || cfgs[0].Origin > before+1500+20000 {
		t.Fatalf("origin %v, started at %d", cfgs, before)
	}
}

func TestN4vProcessesWithoutAWorkerAreSkipped(t *testing.T) {
	b := newL7pBack()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Tests: []string{"processes"}}
	got := l7pCheck(t, RunPcaStateConformance(c), "processes")
	if got.Status != "skip" || !strings.Contains(got.Note, "needs Worker") {
		t.Fatalf("%+v", got)
	}
}

func TestN4vOneInstanceOpensExactlyOneHandle(t *testing.T) {
	b := newL7pBack()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Tests: []string{"one-instance"}}
	if got := l7pCheck(t, RunPcaStateConformance(c), "one-instance"); got.Status != "pass" {
		t.Fatalf("%+v", got)
	}
	if opens, closes := b.counts(); opens != 1 || closes != 1 {
		t.Fatalf("opens %d closes %d (want 1 and 1)", opens, closes)
	}
}

// the worker that cannot start is the one named by which ("a", "b" or "c"); the others exit cleanly
func n4vWorkerFailingAt(t *testing.T, which string) func(string) *exec.Cmd {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "no-such-binary")
	return func(cfgPath string) *exec.Cmd {
		if strings.HasPrefix(filepath.Base(cfgPath), which+".") {
			return exec.Command(missing)
		}
		return l7pChild("exit:0")
	}
}

func TestN4vCrashAfterClaimReportsAChildThatCannotStart(t *testing.T) {
	for _, which := range []string{"a", "b", "c"} {
		b := newL7pBack()
		c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Worker: n4vWorkerFailingAt(t, which), Tests: []string{"crash-after-claim"}}
		got := l7pCheck(t, RunPcaStateConformance(c), "crash-after-claim")
		if got.Status != "fail" || !strings.Contains(got.Note, "no-such-binary") || strings.HasPrefix(got.Note, "child process:") {
			t.Fatalf("child %s: %+v", which, got)
		}
	}
}

func TestN4vCrashAfterClaimReportsARestartFailureBeforeTheRetry(t *testing.T) {
	d := &l7pDouble{t: t, lines: l7pGoodCrashLines, kill: func(n string) bool { return n == "a" }}
	b := newL7pBack()
	calls := 0
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Worker: d.worker, Tests: []string{"crash-after-claim"}}
	c.Restart = func() error {
		calls++
		if calls == 2 {
			return errors.New("l7p second restart refused")
		}
		return nil
	}
	got := l7pCheck(t, RunPcaStateConformance(c), "crash-after-claim")
	if got.Status != "fail" || got.Note != "Restart: l7p second restart refused" || calls != 2 {
		t.Fatalf("%+v after %d restarts", got, calls)
	}
}

func TestN4vRetryAfterTimeoutReportsAnOpenFailure(t *testing.T) {
	for _, n := range []int{1, 2} {
		b := newL7pBack()
		b.failOpen = n
		got := l7pRetry(t, b)
		if got.Status != "fail" || got.Note != "Open: l7p: open refused" {
			t.Fatalf("open %d: %+v", n, got)
		}
	}
}

// ---- which instance each claim reaches -------------------------------------------------------------------------------

type n4vRoute struct {
	mu     sync.Mutex
	last   map[string]int64
	claims map[int64][]int
	opens  int
}

type n4vRouteHandle struct {
	r  *n4vRoute
	id int
}

func (h *n4vRouteHandle) Scope() string { return ScopeShared }

func (h *n4vRouteHandle) Close() error { return nil }

func (h *n4vRouteHandle) Claim(key string, counter int64) (ClaimResult, error) {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	h.r.claims[counter] = append(h.r.claims[counter], h.id)
	if last, ok := h.r.last[key]; ok && counter <= last {
		return ClaimResult{OK: false, LastCounter: &last}, nil
	}
	h.r.last[key] = counter
	return ClaimResult{OK: true}, nil
}

func (r *n4vRoute) open() (StateStore, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opens++
	return &n4vRouteHandle{r: r, id: r.opens - 1}, nil
}

func TestN4vRetryAfterTimeoutRetriesOnTheOtherInstanceOnlyWhenShared(t *testing.T) {
	for _, shared := range []bool{true, false} {
		r := &n4vRoute{last: map[string]int64{}, claims: map[int64][]int{}}
		c := PcaStateConformance{StateStoreConformance: StateStoreConformance{Name: "route", Open: r.open, Shared: shared, Durable: true, Rounds: 2, Copies: 4}, Tests: []string{"retry-after-timeout"}}
		if got := l7pCheck(t, RunPcaStateConformance(c), "retry-after-timeout"); got.Status != "pass" {
			t.Fatalf("shared=%v: %+v", shared, got)
		}
		want := "[0 1] [1] [1 0]"
		if !shared {
			want = "[0 0] [0] [0 0]"
		}
		if got := fmt.Sprint(r.claims[1], r.claims[2], r.claims[3]); got != want {
			t.Fatalf("shared=%v: claims by instance %s, want %s", shared, got, want)
		}
	}
}
