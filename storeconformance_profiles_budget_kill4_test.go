package pca

import (
	"fmt"
	"sync"
	"testing"
)

// p1sc: the budget and bond profiles run against recording doubles over the reference stores. A trace test pins every call a
// check drives (and every argument), so a check that drops an assertion's store read, or changes an amount, time, version or id,
// is caught. A broken-store test corrupts exactly one answer (or breaks one property) and requires the check to report that
// failure, so an assertion that only inspects an answer already in hand cannot be dropped silently.

type p1scState struct {
	mu    sync.Mutex
	lines []string
	n     map[string]int
	hook  func(op string, n int, res map[string]any) map[string]any
}

func (s *p1scState) add(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
}

func (s *p1scState) next(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n[op]++
	return s.n[op]
}

func (s *p1scState) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

func (s *p1scState) fix(op string, n int, res map[string]any, err error) (map[string]any, error) {
	if err != nil || res == nil || s.hook == nil {
		return res, err
	}
	if r := s.hook(op, n, res); r != nil {
		return r, nil
	}
	return res, nil
}

func p1scCp(m map[string]any) map[string]any { return profNorm(m).(map[string]any) }

func p1scWin(req map[string]any) string {
	accs, _ := req["accumulators"].([]any)
	if len(accs) == 0 {
		return ""
	}
	a, _ := accs[0].(map[string]any)
	w, _ := a["win"].(map[string]any)
	if w["kind"] == "period" {
		return fmt.Sprintf(" win=%v/%v", w["ms"], w["t0"])
	}
	return ""
}

type p1scLedger struct {
	inner BudgetLedger
	st    *p1scState
}

func (l *p1scLedger) Reserve(key string, req map[string]any) (map[string]any, error) {
	ev, _ := req["event"].(map[string]any)
	p, _ := ev["params"].(map[string]any)
	l.st.add(fmt.Sprintf("reserve %s id=%v amt=%v t=%v verb=%v ev=%v exp=%v%s", key, ev["id"], p["amount"], ev["t"], ev["verb"], req["expectedVersion"], req["expiresAt"], p1scWin(req)))
	n := l.st.next("reserve")
	r, err := l.inner.Reserve(key, req)
	return l.st.fix("reserve", n, r, err)
}

func (l *p1scLedger) Snapshot(key string) (map[string]any, error) {
	l.st.add("snapshot " + key)
	n := l.st.next("snapshot")
	r, err := l.inner.Snapshot(key)
	return l.st.fix("snapshot", n, r, err)
}

func (l *p1scLedger) Commit(key, id string) (map[string]any, error) {
	l.st.add("commit " + key + " " + id)
	n := l.st.next("commit")
	r, err := l.inner.Commit(key, id)
	return l.st.fix("commit", n, r, err)
}

func (l *p1scLedger) Release(key, id string, evidence map[string]any) (map[string]any, error) {
	l.st.add(fmt.Sprintf("release %s %s ev=%v", key, id, evidence))
	n := l.st.next("release")
	r, err := l.inner.Release(key, id, evidence)
	return l.st.fix("release", n, r, err)
}

func (l *p1scLedger) Start(key, id string) (map[string]any, error) {
	l.st.add("start " + key + " " + id)
	n := l.st.next("start")
	r, err := l.inner.Start(key, id)
	return l.st.fix("start", n, r, err)
}

func (l *p1scLedger) Expire(key string, now float64) (map[string]any, error) {
	l.st.add(fmt.Sprintf("expire %s %v", key, now))
	n := l.st.next("expire")
	r, err := l.inner.Expire(key, now)
	return l.st.fix("expire", n, r, err)
}

func (l *p1scLedger) Durable() bool { return l.inner.Durable() }

func p1scBudAdapter(st *p1scState) ProfileAdapter[BudgetLedger] {
	yes := true
	return ProfileAdapter[BudgetLedger]{Name: "p1sc", Durable: &yes, Create: func() (*ProfileHandle[BudgetLedger], error) {
		kv := NewMemoryAtomicKV()
		mk := func() (BudgetLedger, error) {
			l, err := NewKvBudgetLedger(kv, true)
			if err != nil {
				return nil, err
			}
			return &p1scLedger{inner: l, st: st}, nil
		}
		l, err := mk()
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BudgetLedger]{Store: l, Reopen: mk, Crash: mk}, nil
	}}
}

func p1scRunBud(t *testing.T, name string, hook func(op string, n int, res map[string]any) map[string]any) (ConformanceCheck, []string) {
	t.Helper()
	st := &p1scState{n: map[string]int{}, hook: hook}
	rep := RunBudgetLedgerConformance(p1scBudAdapter(st), []string{name})
	if len(rep.Checks) != 1 {
		t.Fatalf("check %s did not run once: %+v", name, rep.Checks)
	}
	return rep.Checks[0], st.get()
}

func p1scBudTrace(t *testing.T, name string, want []string) {
	t.Helper()
	c, got := p1scRunBud(t, name, nil)
	if c.Status != "pass" {
		t.Fatalf("check %s did not pass: %+v", name, c)
	}
	n1vSameLines(t, got, want)
}

// p1scBudBroken runs a check against a ledger whose answer hook corrupts one property, and requires exactly that failure.
func p1scBudBroken(t *testing.T, name string, hook func(op string, n int, res map[string]any) map[string]any, wantNote string) {
	t.Helper()
	c, _ := p1scRunBud(t, name, hook)
	if c.Status != "fail" || c.Note != wantNote {
		t.Fatalf("check %s: status %q note %q, want a failure %q", name, c.Status, c.Note, wantNote)
	}
}

func p1scR(key, id string, amt, t, ev, exp any, win string) string {
	return fmt.Sprintf("reserve %s id=%v amt=%v t=%v verb=pay ev=%v exp=%v%s", key, id, amt, t, ev, exp, win)
}

// ---- traces -----------------------------------------------------------------------------------------------------------------

func TestP1xScBudgetTraceEmptyKey(t *testing.T) {
	p1scBudTrace(t, "empty-key-is-empty", []string{"snapshot " + budK})
}

func TestP1xScBudgetTraceCapCheck(t *testing.T) {
	k := budK
	p1scBudTrace(t, "reservation-counts-at-once-and-cap-is-inclusive", []string{
		p1scR(k, "a", 150, 1000, nil, nil, ""),
		p1scR(k, "b", 51, 1000, nil, nil, ""),
		p1scR(k, "c", 50, 1000, nil, nil, ""),
		"snapshot " + k,
	})
}

func TestP1xScBudgetTraceRefusal(t *testing.T) {
	k := budK
	p1scBudTrace(t, "a-refusal-writes-nothing", []string{
		p1scR(k, "a", 150, 1000, nil, nil, ""),
		"snapshot " + k,
		p1scR(k, "b", 60, 1000, nil, nil, ""),
		"snapshot " + k,
	})
}

func TestP1xScBudgetTraceReplay(t *testing.T) {
	k := budK
	p1scBudTrace(t, "reserve-retry-is-a-replay", []string{
		p1scR(k, "a", 150, 1000, nil, nil, ""),
		p1scR(k, "a", 150, 1000, nil, nil, ""),
		p1scR(k, "a", 10, 1000, nil, nil, ""),
		"snapshot " + k,
		p1scR(k, "b", 50, 1000, nil, nil, ""),
	})
}

func TestP1xScBudgetTraceCas(t *testing.T) {
	k := budK
	p1scBudTrace(t, "expected-version-is-compare-and-swap", []string{
		p1scR(k, "a", 10, 1000, 0, nil, ""),
		p1scR(k, "b", 10, 1000, 0, nil, ""),
		"snapshot " + k,
		p1scR(k, "b", 10, 1000, 1, nil, ""),
		p1scR(k, "a", 10, 1000, 0, nil, ""),
	})
}

func TestP1xScBudgetTraceKeys(t *testing.T) {
	p1scBudTrace(t, "keys-are-independent", []string{
		p1scR(budK, "a", 200, 1000, nil, nil, ""),
		p1scR(budK2, "a", 200, 1000, nil, nil, ""),
		p1scR(budK, "b", 1, 1000, nil, nil, ""),
		"snapshot " + budK2,
		"snapshot " + budK2,
	})
}

func TestP1xScBudgetTraceWindows(t *testing.T) {
	k := budK
	w := " win=1000/0"
	p1scBudTrace(t, "windows-reset-the-count", []string{
		p1scR(k, "a", 200, 100, nil, nil, w),
		p1scR(k, "b", 1, 900, nil, nil, w),
		p1scR(k, "c", 200, 1100, nil, nil, w),
	})
}

func TestP1xScBudgetTraceEvidence(t *testing.T) {
	k := budK
	ev := func(id string) string {
		return "release " + k + " a ev=map[at:5 id:" + id + " key:" + k + " reason:effect_failed sig:x signer:s v:1]"
	}
	p1scBudTrace(t, "release-evidence-is-stored-and-bound", []string{
		p1scR(k, "a", 10, 1000, nil, nil, ""),
		ev("other"),
		"snapshot " + k,
		ev("a"),
		"snapshot " + k,
	})
}

func TestP1xScBudgetTraceInvalid(t *testing.T) {
	k := budK
	bad := func(id string, amt, tm, verb, ev any) string {
		return fmt.Sprintf("reserve %s id=%v amt=%v t=%v verb=%v ev=%v exp=<nil>", k, id, amt, tm, verb, ev)
	}
	p1scBudTrace(t, "invalid-input-is-refused", []string{
		bad("", 1, 1000, "pay", nil),
		bad("x", 1, 0.5, "pay", nil),
		bad("x", 1, 1000, 7, nil),
		bad("x", 1, 1000, "pay", -1),
		bad("x", 1, 1000, "pay", nil),
		"snapshot " + k,
	})
}

// ---- answers the check holds in hand ----------------------------------------------------------------------------------------

func TestP1xScBudgetEmptyKeyChecksTheVersion(t *testing.T) {
	p1scBudBroken(t, "empty-key-is-empty", func(op string, n int, res map[string]any) map[string]any {
		if op == "snapshot" && n == 1 {
			c := p1scCp(res)
			c["version"] = 1.0
			return c
		}
		return nil
	}, "expected 0, got 1")
}

func TestP1xScBudgetEmptyKeyChecksTheEvents(t *testing.T) {
	p1scBudBroken(t, "empty-key-is-empty", func(op string, n int, res map[string]any) map[string]any {
		if op == "snapshot" && n == 1 {
			c := p1scCp(res)
			c["events"] = []any{map[string]any{"id": "x"}}
			return c
		}
		return nil
	}, "expected 0, got 1")
}

func TestP1xScBudgetCapCheckChecksTheFirstOutcome(t *testing.T) {
	p1scBudBroken(t, "reservation-counts-at-once-and-cap-is-inclusive", func(op string, n int, res map[string]any) map[string]any {
		if op == "reserve" && n == 1 {
			c := p1scCp(res)
			c["outcome"] = "replayed"
			return c
		}
		return nil
	}, `expected "reserved", got "replayed"`)
}

func TestP1xScBudgetCapCheckChecksThePostValue(t *testing.T) {
	p1scBudBroken(t, "reservation-counts-at-once-and-cap-is-inclusive", func(op string, n int, res map[string]any) map[string]any {
		if op == "reserve" && n == 1 {
			c := p1scCp(res)
			c["post"] = map[string]any{"spend": 149.0}
			return c
		}
		return nil
	}, `expected {"spend":150}, got {"spend":149}`)
}

func TestP1xScBudgetCapCheckChecksTheTotal(t *testing.T) {
	p1scBudBroken(t, "reservation-counts-at-once-and-cap-is-inclusive", func(op string, n int, res map[string]any) map[string]any {
		if op == "snapshot" && n == 1 {
			c := p1scCp(res)
			e := c["events"].([]any)[0].(map[string]any)
			e["params"].(map[string]any)["amount"] = 149.0
			return c
		}
		return nil
	}, "expected 200, got 199")
}

// budStart's later start of a released reservation: the refused shape names the status, the other shape names the outcome.
func TestP1xScBudgetStartChecksTheRefusedStatus(t *testing.T) {
	p1scBudBroken(t, "start-rules", func(op string, n int, res map[string]any) map[string]any {
		if op == "start" && n == 6 {
			return map[string]any{"outcome": "refused", "status": "settled"}
		}
		return nil
	}, `expected "released", got "settled"`)
}

func TestP1xScBudgetStartChecksTheOutcomeOfAReleasedReservation(t *testing.T) {
	p1scBudBroken(t, "start-rules", func(op string, n int, res map[string]any) map[string]any {
		if op == "start" && n == 6 {
			return map[string]any{"outcome": "settled"}
		}
		return nil
	}, `expected "released", got "settled"`)
}

func TestP1xScBudgetStartChecksThatAnUnstartedReservationStaysUnstarted(t *testing.T) {
	p1scBudBroken(t, "start-rules", func(op string, n int, res map[string]any) map[string]any {
		if op == "snapshot" && n == 3 {
			c := p1scCp(res)
			for _, e := range c["events"].([]any) {
				if m := e.(map[string]any); m["id"] == "c" {
					m["started"] = true
				}
			}
			return c
		}
		return nil
	}, "expected null, got true")
}

// ---- bond store -------------------------------------------------------------------------------------------------------------

type p1scBondSt struct {
	mu     sync.Mutex
	lines  []string
	commit func(inner BondStore, plan map[string]any, at float64) (map[string]any, error)
	read   func(q, res map[string]any) map[string]any
}

func (s *p1scBondSt) add(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
}

func (s *p1scBondSt) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

type p1scBond struct {
	inner BondStore
	who   string
	st    *p1scBondSt
}

func (b *p1scBond) Read(q map[string]any) (map[string]any, error) {
	b.st.add(fmt.Sprintf("read %s %v|%v", b.who, q["claimId"], q["depositor"]))
	res, err := b.inner.Read(q)
	if err == nil && res != nil && b.st.read != nil {
		if r := b.st.read(q, res); r != nil {
			return r, nil
		}
	}
	return res, err
}

func (b *p1scBond) Deposit(account string, amount float64) (float64, error) {
	b.st.add(fmt.Sprintf("deposit %s %s %v", b.who, account, amount))
	return b.inner.Deposit(account, amount)
}

func (b *p1scBond) Commit(plan map[string]any, at float64) (map[string]any, error) {
	b.st.add(n1vPlanLine(b.who, plan, at))
	if b.st.commit != nil {
		return b.st.commit(b.inner, plan, at)
	}
	return b.inner.Commit(plan, at)
}

func p1scBondAdapter(st *p1scBondSt) ProfileAdapter[BondStore] {
	yes := true
	return ProfileAdapter[BondStore]{Name: "p1sc", Durable: &yes, Create: func() (*ProfileHandle[BondStore], error) {
		kv := NewMemoryAtomicKV()
		mk := func(who string) (BondStore, error) {
			s, err := NewKvBondStore(kv)
			if err != nil {
				return nil, err
			}
			return &p1scBond{inner: s, who: who, st: st}, nil
		}
		s, err := mk("store")
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BondStore]{Store: s, Reopen: func() (BondStore, error) { return mk("other") }, Crash: func() (BondStore, error) { return mk("back") }}, nil
	}}
}

func p1scRunBond(t *testing.T, name string, st *p1scBondSt) ConformanceCheck {
	t.Helper()
	rep := RunBondStoreConformance(p1scBondAdapter(st), []string{name})
	if len(rep.Checks) != 1 {
		t.Fatalf("check %s did not run once: %+v", name, rep.Checks)
	}
	return rep.Checks[0]
}

func p1scBondTrace(t *testing.T, name string, want []string) {
	t.Helper()
	st := &p1scBondSt{}
	if c := p1scRunBond(t, name, st); c.Status != "pass" {
		t.Fatalf("check %s did not pass: %+v", name, c)
	}
	n1vSameLines(t, st.get(), want)
}

func p1scBondBroken(t *testing.T, name string, st *p1scBondSt, wantNote string) {
	t.Helper()
	c := p1scRunBond(t, name, st)
	if c.Status != "fail" || c.Note != wantNote {
		t.Fatalf("check %s: status %q note %q, want a failure %q", name, c.Status, c.Note, wantNote)
	}
}

func p1scOpen(who, id, dep, amt, obs string) string {
	return fmt.Sprintf("commit %s %s open amt=%s ev= obs=%s at=1 sig=sig exp=none next=open moves=%s:debit:%s,escrow:credit:%s open=%s/%s", who, id, amt, obs, dep, amt, amt, amt, dep)
}

func p1scRelease(who, id, dep, amt, obs string) string {
	return fmt.Sprintf("commit %s %s release amt=%s ev= obs=%s at=1 sig=sig exp=open next=released moves=escrow:debit:%s,%s:credit:%s", who, id, amt, obs, amt, dep, amt)
}

func p1scSlash(who, id, amt, half, ev, obs string) string {
	return fmt.Sprintf("commit %s %s slash amt=%s ev=%s obs=%s at=1 sig=sig exp=open next=slashed moves=escrow:debit:%s,chal:credit:%s,treasury:credit:%s split=%s/%s/0/%s/chal/pool/treasury", who, id, amt, ev, obs, amt, half, half, amt, half, half)
}

func p1scRead(who, claim, dep string) string { return "read " + who + " " + claim + "|" + dep }

func TestP1xScBondTraceOpen(t *testing.T) {
	p1scBondTrace(t, "open-is-atomic-and-recorded", []string{
		"deposit store alice 100",
		p1scOpen("store", "b1", "alice", "60", "500"),
		p1scRead("store", "b1", "alice"),
		p1scRead("store", "", "escrow"),
	})
}

func TestP1xScBondTraceOverdraft(t *testing.T) {
	p1scBondTrace(t, "open-overdraft-refused-without-trace", []string{
		"deposit store alice 10",
		p1scOpen("store", "b1", "alice", "60", "900"),
		p1scRead("store", "b1", "alice"),
		p1scRead("store", "", "escrow"),
	})
}

func TestP1xScBondTraceOpenRetry(t *testing.T) {
	p1scBondTrace(t, "open-retry-is-replayed-and-different-terms-conflict", []string{
		"deposit store alice 100",
		p1scOpen("store", "b1", "alice", "60", "1"),
		p1scOpen("store", "b1", "alice", "60", "2"),
		p1scOpen("store", "b1", "alice", "61", "3"),
		p1scOpen("store", "b1", "bob", "60", "3"),
		p1scRead("store", "", "alice"),
		p1scRead("store", "", "escrow"),
		p1scRead("store", "b1", "<nil>"),
	})
}

func TestP1xScBondTraceSnapshots(t *testing.T) {
	p1scBondTrace(t, "reads-are-snapshots", []string{
		"deposit store alice 100",
		p1scOpen("store", "b", "alice", "10", "1"),
		p1scRead("store", "b", "alice"),
		p1scRead("store", "b", "alice"),
	})
}

func TestP1xScBondTraceHostileNames(t *testing.T) {
	var want []string
	for _, n := range []string{"__proto__", "constructor", "toString", "hasOwnProperty"} {
		want = append(want,
			"deposit store "+n+" 50",
			p1scOpen("store", n, n, "20", "1"),
			p1scRead("store", "", n),
			p1scRead("store", n, "<nil>"),
		)
	}
	want = append(want, p1scRead("store", "valueOf", "<nil>"), p1scRead("store", "", "valueOf"))
	p1scBondTrace(t, "hostile-names-are-plain-keys", want)
}

func TestP1xScBondTraceReopen(t *testing.T) {
	p1scBondTrace(t, "state-survives-reopen", []string{
		"deposit store alice 100",
		p1scOpen("store", "a", "alice", "40", "7"),
		p1scOpen("store", "b", "alice", "20", "8"),
		p1scSlash("store", "b", "20", "10", "ev", "9"),
		p1scRead("other", "b", "alice"),
		p1scRead("other", "", "escrow"),
		p1scRead("other", "", "chal"),
		p1scRead("other", "", "treasury"),
		p1scSlash("other", "b", "20", "10", "ev", "10"),
	})
}

// A release racing a slash: with the releases (or the slashes) refused before they reach the store, the winner is known, so
// both branches of the check's expected balances run every time.
func p1scForce(next string) *p1scBondSt {
	return &p1scBondSt{commit: func(inner BondStore, plan map[string]any, at float64) (map[string]any, error) {
		if plan["next"] == next {
			return map[string]any{"outcome": "conflict"}, nil
		}
		return inner.Commit(plan, at)
	}}
}

func TestP1xScBondRaceConflictSlashWinsAndDrivesExactCalls(t *testing.T) {
	st := p1scForce("released")
	if c := p1scRunBond(t, "racing-conflicting-settles-have-one-winner", st); c.Status != "pass" {
		t.Fatalf("did not pass: %+v", c)
	}
	want := []string{
		"deposit store alice 100",
		p1scOpen("store", "b", "alice", "40", "1"),
		p1scRelease("store", "b", "alice", "40", "5"),
		p1scRelease("other", "b", "alice", "40", "5"),
		p1scSlash("other", "b", "40", "20", "ev", "5"),
		p1scSlash("store", "b", "40", "20", "ev", "5"),
		p1scRead("store", "b", "<nil>"),
	}
	for _, a := range []string{"alice", "escrow", "chal", "treasury"} {
		want = append(want, p1scRead("store", "", a))
	}
	for _, a := range bondAccounts {
		want = append(want, p1scRead("store", "", a))
	}
	n1vSameLines(t, k14xSortedCopy(st.get()), k14xSortedCopy(want))
}

func TestP1xScBondRaceConflictReleaseWins(t *testing.T) {
	if c := p1scRunBond(t, "racing-conflicting-settles-have-one-winner", p1scForce("slashed")); c.Status != "pass" {
		t.Fatalf("did not pass: %+v", c)
	}
}

func TestP1xScBondRaceConflictChecksTheCommittedCount(t *testing.T) {
	st := &p1scBondSt{commit: func(inner BondStore, plan map[string]any, at float64) (map[string]any, error) {
		r, err := inner.Commit(plan, at)
		if err == nil && plan["next"] != "open" && pOutcome(r) == "committed" {
			return map[string]any{"outcome": "weird"}, nil
		}
		return r, err
	}}
	p1scBondBroken(t, "racing-conflicting-settles-have-one-winner", st, "expected 1, got 0")
}

func TestP1xScBondRaceConflictChecksTheLosersCount(t *testing.T) {
	st := &p1scBondSt{commit: func(inner BondStore, plan map[string]any, at float64) (map[string]any, error) {
		r, err := inner.Commit(plan, at)
		if err == nil && plan["next"] != "open" && pOutcome(r) != "committed" {
			return map[string]any{"outcome": "weird"}, nil
		}
		return r, err
	}}
	p1scBondBroken(t, "racing-conflicting-settles-have-one-winner", st, "expected 3, got 0")
}

// ---- reads-are-snapshots: a store that hands out live state --------------------------------------------------------------------

// p1scAlias returns a read hook for the check's own snapshot read ({b, alice}). The first read is the snapshot the check
// mutates; the second read is fresh except for the part named by mode, which is taken from the mutated first answer.
func p1scAlias(mode string) func(q, res map[string]any) map[string]any {
	n := 0
	var saved map[string]any
	return func(q, res map[string]any) map[string]any {
		if q["claimId"] != "b" || q["depositor"] != "alice" {
			return nil
		}
		n++
		c := p1scCp(res)
		if n == 1 {
			saved = c
			switch mode {
			case "nobond":
				delete(c, "bond")
			case "typed":
				c["balances"] = [][]any{{"alice", 90.0}}
			}
			return c
		}
		sb, _ := saved["bond"].(map[string]any)
		cb, _ := c["bond"].(map[string]any)
		switch mode {
		case "amount":
			cb["amount"] = sb["amount"]
		case "records":
			cb["records"] = sb["records"]
		case "balances", "nobond":
			c["balances"] = saved["balances"]
		}
		return c
	}
}

func TestP1xScBondSnapshotAliasedAmountIsCaught(t *testing.T) {
	p1scBondBroken(t, "reads-are-snapshots", &p1scBondSt{read: p1scAlias("amount")}, "expected 10, got 999")
}

func TestP1xScBondSnapshotAliasedRecordsAreCaught(t *testing.T) {
	p1scBondBroken(t, "reads-are-snapshots", &p1scBondSt{read: p1scAlias("records")}, "expected 1, got 0")
}

func TestP1xScBondSnapshotAliasedBalancesAreCaught(t *testing.T) {
	p1scBondBroken(t, "reads-are-snapshots", &p1scBondSt{read: p1scAlias("balances")}, `expected [["alice",90]], got [["alice",12345]]`)
}

func TestP1xScBondSnapshotWithoutABondStillMutatesTheBalances(t *testing.T) {
	p1scBondBroken(t, "reads-are-snapshots", &p1scBondSt{read: p1scAlias("nobond")}, `expected [["alice",90]], got [["alice",12345]]`)
}

func TestP1xScBondSnapshotMutationPanicIsRecovered(t *testing.T) {
	st := &p1scBondSt{read: p1scAlias("typed")}
	if c := p1scRunBond(t, "reads-are-snapshots", st); c.Status != "pass" {
		t.Fatalf("a snapshot of another shape must not fail the check: %+v", c)
	}
}
