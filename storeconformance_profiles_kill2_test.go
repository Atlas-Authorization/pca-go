package pca

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func profPanics(t *testing.T, f func()) (msg string) {
	t.Helper()
	defer func() {
		r := recover()
		pf, ok := r.(profileFailure)
		if !ok {
			t.Fatalf("expected a profileFailure panic, got %v", r)
		}
		msg = pf.msg
	}()
	f()
	return ""
}

func TestProfileAssertionHelpers(t *testing.T) {
	if m := profPanics(t, func() { pEq(1, 2) }); m != "expected 2, got 1" {
		t.Fatal(m)
	}
	if m := profPanics(t, func() { pEq(1, 2, "ctx") }); m != "ctx: expected 2, got 1" {
		t.Fatal(m)
	}
	pEq(map[string]any{"a": 1}, map[string]any{"a": 1.0})
	if m := profPanics(t, func() { pOK(false, "boom") }); m != "boom" {
		t.Fatal(m)
	}
	pOK(true, "never")
	if m := profPanics(t, func() { pNoErr(errors.New("bad")) }); m != "unexpected error: bad" {
		t.Fatal(m)
	}
	pNoErr(nil)
	if m := profPanics(t, func() { pRejects(1, nil) }); m != "expected an error, none was returned" {
		t.Fatal(m)
	}
	pRejects(1, errors.New("x"))
	if pMust(7, nil) != 7 {
		t.Fatal("pMust")
	}
	rs := []any{map[string]any{"outcome": "a"}, map[string]any{"outcome": "b"}, map[string]any{"outcome": "a"}, "x", nil}
	if pCount(rs, "a") != 2 || pCount(rs, "b") != 1 || pCount(rs, "z") != 0 || pOutcome("x") != "" {
		t.Fatal("pCount/pOutcome")
	}
}

func TestPRaceRunsAllAndReRaisesPanics(t *testing.T) {
	out := pRace(func() any { return 1 }, func() any { return 2 }, func() any { return 3 })
	if len(out) != 3 || out[0] != 1 || out[1] != 2 || out[2] != 3 {
		t.Fatalf("%v", out)
	}
	done := make(chan struct{})
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("a panic in a racer must be re-raised")
			}
		}()
		pRace(func() any { panic("boom") }, func() any { close(done); return nil })
	}()
	<-done
}

func TestPBackgroundSwallowsPanics(t *testing.T) {
	ran := make(chan struct{})
	pBackground(func() { defer close(ran); panic("dropped") })
	<-ran
}

func TestRunProfileBranches(t *testing.T) {
	mk := func(name, needs string, run func(h *ProfileHandle[int])) ProfileCheck[int] {
		return ProfileCheck[int]{Name: name, Needs: needs, Run: run}
	}
	ran := map[string]int{}
	closed := 0
	no, yes := false, true
	good := func(durable *bool, crash bool) ProfileAdapter[int] {
		return ProfileAdapter[int]{Name: "ad", Durable: durable, Create: func() (*ProfileHandle[int], error) {
			h := &ProfileHandle[int]{Close: func() error { closed++; return nil }}
			if crash {
				h.Crash = func() (int, error) { return 0, nil }
			}
			return h, nil
		}}
	}
	checks := []ProfileCheck[int]{
		mk("plain", "", func(h *ProfileHandle[int]) { ran["plain"]++ }),
		mk("dur", "durable", func(h *ProfileHandle[int]) {
			ran["dur"]++
			if h.adapterDurable == nil || *h.adapterDurable != true {
				panic("adapterDurable not propagated")
			}
		}),
		mk("cr", "crash", func(h *ProfileHandle[int]) { ran["cr"]++ }),
		mk("fails", "", func(h *ProfileHandle[int]) { pFail("nope %d", 1) }),
		mk("panics", "", func(h *ProfileHandle[int]) { panic("odd") }),
	}
	status := func(r ConformanceReport) string {
		var b strings.Builder
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "%s=%s|%s;", c.Name, c.Status, c.Note)
		}
		return b.String()
	}

	rep := runProfile("L", checks, good(&yes, true), nil)
	if rep.Name != "L: ad" {
		t.Fatal(rep.Name)
	}
	want := "plain=pass|;dur=pass|;cr=pass|;fails=fail|nope 1;panics=fail|panic: odd;"
	if got := status(rep); got != want {
		t.Fatalf("%s", got)
	}
	if closed != 5 {
		t.Fatalf("Close called %d times", closed)
	}

	rep = runProfile("L", checks[:3], good(&no, false), nil)
	if got := status(rep); got != "plain=pass|;dur=skip|the adapter declares durable: false;cr=skip|the adapter has no Crash;" {
		t.Fatal(got)
	}
	if rep = runProfile("L", checks[:2], good(nil, false), nil); status(rep) != "plain=pass|;dur=pass|;" {
		t.Fatal(status(rep))
	}

	ran = map[string]int{}
	rep = runProfile("L", checks[:3], good(&yes, true), []string{"cr", "plain"})
	if status(rep) != "plain=pass|;cr=pass|;" || ran["dur"] != 0 {
		t.Fatal(status(rep))
	}
	if rep = runProfile("L", checks[:3], good(&yes, true), []string{}); len(rep.Checks) != 0 {
		t.Fatalf("an empty filter selects nothing: %s", status(rep))
	}

	rep = runProfile("L", checks[:1], ProfileAdapter[int]{Name: "nocreate"}, nil)
	if status(rep) != "plain=fail|Create is required;" {
		t.Fatal(status(rep))
	}
	// a failed Create reports the failure and moves on to the next check
	bad := ProfileAdapter[int]{Name: "bad", Create: func() (*ProfileHandle[int], error) { return nil, errors.New("down") }}
	rep = runProfile("L", checks[:2], bad, nil)
	if status(rep) != "plain=fail|create: down;dur=fail|create: down;" {
		t.Fatal(status(rep))
	}
	// a handle without Close is fine
	nc := ProfileAdapter[int]{Name: "nc", Create: func() (*ProfileHandle[int], error) { return &ProfileHandle[int]{}, nil }}
	if rep = runProfile("L", checks[:1], nc, nil); status(rep) != "plain=pass|;" {
		t.Fatal(status(rep))
	}
}

// fakeLease is a LeaseStore with a settable clock and record.
type fakeLease struct {
	rec     map[string]any
	now     float64
	readErr error
	nowErr  error
	casErr  error
	casOK   bool
}

func (f *fakeLease) Read() (map[string]any, error) { return f.rec, f.readErr }
func (f *fakeLease) Now() (float64, error)         { return f.now, f.nowErr }
func (f *fakeLease) Cas(expected, next map[string]any) (bool, error) {
	if f.casErr != nil {
		return false, f.casErr
	}
	if f.casOK {
		f.rec = next
	}
	return f.casOK, nil
}

func TestLeaseOptsBounds(t *testing.T) {
	for _, c := range []struct {
		holder    string
		ttl, skew float64
		want      bool
	}{
		{"a", 2, 0, true}, {"a", 2, 1, true}, {"a", 2, 2, false}, {"a", 1, 0, false}, {"a", 2.5, 0, false},
		{"a", MaxGuardianLeaseTtlMs, 0, true}, {"a", MaxGuardianLeaseTtlMs + 1, 0, false}, {"a", 10, -1, false},
		{"", 10, 0, false}, {strings.Repeat("a", 256), 10, 0, true}, {strings.Repeat("a", 257), 10, 0, false},
	} {
		if got := leaseOpts(c.holder, c.ttl, c.skew); got != c.want {
			t.Fatalf("leaseOpts(%d chars,%v,%v) = %v", len(c.holder), c.ttl, c.skew, got)
		}
	}
}

func TestLeaseSnapshotErrors(t *testing.T) {
	boom := errors.New("boom")
	if c, n, err := leaseSnapshot(&fakeLease{readErr: boom, now: 5}); c != nil || n != 0 || err != boom {
		t.Fatalf("%v %v %v", c, n, err)
	}
	if c, n, err := leaseSnapshot(&fakeLease{nowErr: boom, now: 5}); c != nil || n != 0 || err != boom {
		t.Fatalf("%v %v %v", c, n, err)
	}
	bad := &fakeLease{rec: map[string]any{"holder": "a"}, now: 5}
	if c, n, err := leaseSnapshot(bad); c != nil || n != 0 || err == nil || err.Error() != "corrupt lease state" {
		t.Fatalf("%v %v %v", c, n, err)
	}
	if _, n, err := leaseSnapshot(&fakeLease{now: 5}); err != nil || n != 5 {
		t.Fatalf("%v %v", n, err)
	}
}

func TestGuardianAcquireReleasedLeaseEarlyClock(t *testing.T) {
	// a released lease (expiresAt 0) is free even while the clock is still inside the skew window
	f := &fakeLease{rec: map[string]any{"holder": "a", "epoch": 3.0, "expiresAt": 0.0}, now: 10, casOK: true}
	r := GuardianAcquireLease(f, "b", 100, 1000)
	if r["ok"] != true || jsF(r["lease"].(map[string]any)["epoch"]) != 4 {
		t.Fatalf("%v", r)
	}
	// a live lease inside its skew window is held; one exactly at the window edge is free
	f = &fakeLease{rec: map[string]any{"holder": "a", "epoch": 3.0, "expiresAt": 50.0}, now: 1049, casOK: true}
	if r := GuardianAcquireLease(f, "b", 100, 1000); r["reason"] != "held" {
		t.Fatalf("%v", r)
	}
	f.now = 1050
	if r := GuardianAcquireLease(f, "b", 100, 1000); r["ok"] != true {
		t.Fatalf("%v", r)
	}
	if r := GuardianAcquireLease(&fakeLease{now: 7, casOK: true}, "b", 100, 10); jsF(r["lease"].(map[string]any)["epoch"]) != 1 || jsF(r["lease"].(map[string]any)["expiresAt"]) != 107 {
		t.Fatalf("%v", r)
	}
	if r := GuardianAcquireLease(&fakeLease{now: 7}, "b", 100, 10); r["reason"] != "lost-race" {
		t.Fatalf("%v", r)
	}
	if r := GuardianAcquireLease(&fakeLease{now: 7, casErr: errors.New("io")}, "b", 100, 10); r["reason"] != "store-error" || r["detail"] != "io" {
		t.Fatalf("%v", r)
	}
	if r := GuardianAcquireLease(&fakeLease{now: 7, readErr: errors.New("rd")}, "b", 100, 10); r["reason"] != "store-error" || r["detail"] != "rd" {
		t.Fatalf("%v", r)
	}
	if r := GuardianAcquireLease(&fakeLease{now: 7}, "", 100, 10); r["reason"] != "invalid" {
		t.Fatalf("%v", r)
	}
}
