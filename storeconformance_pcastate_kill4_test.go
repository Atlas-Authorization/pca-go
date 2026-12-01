package pca

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestP4xRoundsPresentEveryCounterFromOne(t *testing.T) {
	for _, name := range []string{"one-instance", "instances"} {
		b := newL7pBack()
		c := PcaStateConformance{StateStoreConformance: b.conf("p4x"), Tests: []string{name}}
		if got := l7pCheck(t, RunPcaStateConformance(c), name); got.Status != "pass" {
			t.Fatalf("%s: %+v", name, got)
		}
		seen := map[string]bool{}
		b.mu.Lock()
		for _, e := range b.events {
			seen[e] = true
		}
		b.mu.Unlock()
		if !seen["claim:1"] || !seen["claim:2"] || seen["claim:0"] || seen["claim:3"] {
			t.Fatalf("%s: claims seen %v (want exactly counters 1 and 2)", name, seen)
		}
	}
}

func TestP4xGuardResolvesOnlyItsOwnGrant(t *testing.T) {
	fx, err := makePcaStateFixture(1)
	if err != nil {
		t.Fatal(err)
	}
	other := map[string]any{}
	for k, v := range fx.grant {
		other[k] = v
	}
	other["id"] = "p4x-other-grant"
	fx.grant = other
	st, err := newL7pBack().open()
	if err != nil {
		t.Fatal(err)
	}
	h, err := fx.guard(st, false)
	if err != nil {
		t.Fatal(err)
	}
	if o := fx.present(h, 1); o != psError {
		t.Fatalf("outcome %s", o)
	}
	if got := fmt.Sprint(fx.denied.Load()); !strings.Contains(got, "guard error (fail closed): unknown grant") {
		t.Fatalf("a reference to another grant was not refused as unknown: %s", got)
	}
}

func TestP4xRaceCountsEachOutcome(t *testing.T) {
	for _, tc := range []struct {
		code    int
		body    string
		a, r, e int
	}{
		{http.StatusNoContent, "", 3, 0, 0},
		{http.StatusForbidden, `{"checks":{"replay":"fail"},"reason":"claim lost"}`, 0, 3, 0},
		{http.StatusInternalServerError, "no", 0, 0, 3},
	} {
		tc := tc
		fx := &pcaStateFixture{Headers: []string{"H1"}}
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(tc.body))
		})
		a, r, e := fx.race([]http.Handler{h}, 1, 3)
		if a != tc.a || r != tc.r || e != tc.e {
			t.Fatalf("code %d: admitted %d replays %d errors %d", tc.code, a, r, e)
		}
	}
}

func TestP4xClaimConcurrentIsSelectable(t *testing.T) {
	b := newL7pBack()
	c := PcaStateConformance{StateStoreConformance: b.conf("p4x"), Tests: []string{"claim-concurrent"}}
	rep := RunPcaStateConformance(c)
	if len(rep.Checks) != 1 || rep.Checks[0].Name != "claim-concurrent" || rep.Checks[0].Status != "pass" {
		t.Fatalf("%s", rep)
	}
}

type p4xProcHandle struct{ *l7pHandle }

func (p4xProcHandle) Scope() string { return ScopeProcess }

func TestP4xInstancesReportsOpenAndConstructionFailures(t *testing.T) {
	b := newL7pBack()
	b.failOpen = 1
	c := PcaStateConformance{StateStoreConformance: b.conf("p4x"), Tests: []string{"instances"}}
	if got := l7pCheck(t, RunPcaStateConformance(c), "instances"); got.Status != "fail" || got.Note != "Open: l7p: open refused" {
		t.Fatalf("%+v", got)
	}
	b = newL7pBack()
	c = PcaStateConformance{StateStoreConformance: b.conf("p4x"), Tests: []string{"instances"}}
	c.Open = func() (StateStore, error) {
		h, err := b.open()
		return &p4xProcHandle{h.(*l7pHandle)}, err
	}
	got := l7pCheck(t, RunPcaStateConformance(c), "instances")
	if got.Status != "fail" || !strings.HasPrefix(got.Note, "refused in multi-instance mode: ") {
		t.Fatalf("a process-scoped store behind several instances: %+v", got)
	}
}

func TestP4xProcessesCheckEveryRound(t *testing.T) {
	for _, tc := range []struct {
		p0, p1 [2]pcaStateWorkerLine
		want   string
	}{
		{
			[2]pcaStateWorkerLine{{Counter: 1, Admitted: 1}, {Counter: 2, Admitted: 1}},
			[2]pcaStateWorkerLine{{Counter: 1, Replays: 1}, {Counter: 2, Admitted: 1}},
			"round 2: 2 admissions across 2 processes (want exactly 1)",
		},
		{
			[2]pcaStateWorkerLine{{Counter: 1, Admitted: 1}, {Counter: 2, Replays: 1}},
			[2]pcaStateWorkerLine{{Counter: 1, Replays: 1}, {Counter: 2, Replays: 1}},
			"round 2: 0 admissions across 2 processes (want exactly 1)",
		},
	} {
		tc := tc
		d := &l7pDouble{t: t, lines: func(name string) []pcaStateWorkerLine {
			if name == "p0" {
				return tc.p0[:]
			}
			return tc.p1[:]
		}}
		if got := l7pProcesses(t, 2, d.worker); got.Status != "fail" || got.Note != tc.want {
			t.Fatalf("%+v want %q", got, tc.want)
		}
	}
}

func TestP4xCrashAfterClaimRemovesItsDirectory(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	t.Setenv("TMP", base)
	t.Setenv("TEMP", base)
	d := &l7pDouble{t: t, lines: l7pGoodCrashLines, kill: func(n string) bool { return n == "a" }}
	if got, _ := l7pCrashWorkers(t, d); got.Status != "pass" {
		t.Fatalf("%+v", got)
	}
	ents, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "pcasc-pstate-") {
			t.Fatalf("the fixture directory %s was left behind", e.Name())
		}
	}
}
