package pca

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

// n1v: recording doubles over the reference stores. Every call a profile check drives (and every argument) is logged, so a
// check that drives a different amount, time, id or count of calls than the reference profile is caught.

type n1vLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *n1vLog) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
}

func (l *n1vLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

func n1vSameLines(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls differ\n got: %s\nwant: %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
}

// ---- budget ledger ---------------------------------------------------------------------------------------------------------

type n1vLedger struct {
	inner BudgetLedger
	log   *n1vLog
}

func (l *n1vLedger) Reserve(key string, req map[string]any) (map[string]any, error) {
	ev, _ := req["event"].(map[string]any)
	p, _ := ev["params"].(map[string]any)
	l.log.add(fmt.Sprintf("reserve %s %v %v exp=%v", key, ev["id"], p["amount"], req["expiresAt"]))
	return l.inner.Reserve(key, req)
}

func (l *n1vLedger) Snapshot(key string) (map[string]any, error) { return l.inner.Snapshot(key) }

func (l *n1vLedger) Commit(key, id string) (map[string]any, error) {
	l.log.add(fmt.Sprintf("commit %s %s", key, id))
	return l.inner.Commit(key, id)
}

func (l *n1vLedger) Release(key, id string, evidence map[string]any) (map[string]any, error) {
	l.log.add(fmt.Sprintf("release %s %s", key, id))
	return l.inner.Release(key, id, evidence)
}

func (l *n1vLedger) Start(key, id string) (map[string]any, error) {
	l.log.add(fmt.Sprintf("start %s %s", key, id))
	return l.inner.Start(key, id)
}

func (l *n1vLedger) Expire(key string, now float64) (map[string]any, error) {
	l.log.add(fmt.Sprintf("expire %s %v", key, now))
	return l.inner.Expire(key, now)
}

func (l *n1vLedger) Durable() bool { return l.inner.Durable() }

func n1vBudgetAdapter(log *n1vLog) ProfileAdapter[BudgetLedger] {
	yes := true
	return ProfileAdapter[BudgetLedger]{Name: "n1v", Durable: &yes, Create: func() (*ProfileHandle[BudgetLedger], error) {
		kv := NewMemoryAtomicKV()
		mk := func() (BudgetLedger, error) {
			l, err := NewKvBudgetLedger(kv, true)
			if err != nil {
				return nil, err
			}
			return &n1vLedger{inner: l, log: log}, nil
		}
		l, err := mk()
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BudgetLedger]{Store: l, Reopen: mk, Crash: mk}, nil
	}}
}

func n1vRunBudget(t *testing.T, name string) []string {
	t.Helper()
	log := &n1vLog{}
	rep := RunBudgetLedgerConformance(n1vBudgetAdapter(log), []string{name})
	if len(rep.Checks) != 1 || rep.Checks[0].Status != "pass" {
		t.Fatalf("check %s did not pass: %+v", name, rep.Checks)
	}
	return log.get()
}

func TestN1vBudgetExpiryDrivesExactReservesAndTimes(t *testing.T) {
	k := budK
	n1vSameLines(t, n1vRunBudget(t, "expiry-releases-only-open-reservations-past-their-deadline"), []string{
		"reserve " + k + " a 40 exp=500",
		"reserve " + k + " b 40 exp=500",
		"reserve " + k + " c 40 exp=<nil>",
		"reserve " + k + " d 40 exp=500",
		"commit " + k + " b",
		"start " + k + " d",
		"expire " + k + " 499",
		"expire " + k + " 500",
		"expire " + k + " 10000",
		"commit " + k + " a",
		"start " + k + " a",
	})
}

func TestN1vBudgetStartReservesExactEvents(t *testing.T) {
	var got []string
	for _, l := range n1vRunBudget(t, "start-rules") {
		if strings.HasPrefix(l, "reserve ") {
			got = append(got, l)
		}
	}
	k := budK
	n1vSameLines(t, got, []string{
		"reserve " + k + " a 10 exp=5",
		"reserve " + k + " b 10 exp=<nil>",
		"reserve " + k + " c 10 exp=<nil>",
	})
}

// ---- bond store ------------------------------------------------------------------------------------------------------------

type n1vBond struct {
	inner BondStore
	who   string
	log   *n1vLog
}

func n1vPlanLine(who string, plan map[string]any, at float64) string {
	rec, _ := plan["record"].(map[string]any)
	var mv []string
	moves, _ := plan["moves"].([]any)
	for _, m := range moves {
		mm, _ := m.(map[string]any)
		mv = append(mv, fmt.Sprintf("%v:%v:%v", mm["account"], mm["op"], mm["amount"]))
	}
	s := fmt.Sprintf("commit %s %v %v amt=%v ev=%v obs=%v at=%v sig=%v exp=%v next=%v moves=%s", who, rec["claimId"], rec["action"], rec["amount"],
		rec["evidenceDigest"], at, rec["at"], rec["sig"], plan["expect"], plan["next"], strings.Join(mv, ","))
	if o, ok := plan["open"].(map[string]any); ok {
		s += fmt.Sprintf(" open=%v/%v", o["amount"], o["depositor"])
	}
	if sp, ok := rec["split"].(map[string]any); ok {
		s += fmt.Sprintf(" split=%v/%v/%v/%v/%v/%v/%v", sp["amount"], sp["challengerReward"], sp["victimCompensation"], sp["treasuryRemainder"],
			sp["challengerAccount"], sp["victimAccount"], sp["treasuryAccount"])
	}
	return s
}

func (b *n1vBond) Read(q map[string]any) (map[string]any, error) {
	b.log.add(fmt.Sprintf("read %s %v|%v", b.who, q["claimId"], q["depositor"]))
	return b.inner.Read(q)
}

func (b *n1vBond) Deposit(account string, amount float64) (float64, error) {
	b.log.add(fmt.Sprintf("deposit %s %s %v", b.who, account, amount))
	return b.inner.Deposit(account, amount)
}

func (b *n1vBond) Commit(plan map[string]any, at float64) (map[string]any, error) {
	b.log.add(n1vPlanLine(b.who, plan, at))
	return b.inner.Commit(plan, at)
}

func n1vBondAdapter(log *n1vLog) ProfileAdapter[BondStore] {
	yes := true
	return ProfileAdapter[BondStore]{Name: "n1v", Durable: &yes, Create: func() (*ProfileHandle[BondStore], error) {
		kv := NewMemoryAtomicKV()
		mk := func(who string) (BondStore, error) {
			s, err := NewKvBondStore(kv)
			if err != nil {
				return nil, err
			}
			return &n1vBond{inner: s, who: who, log: log}, nil
		}
		s, err := mk("store")
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BondStore]{Store: s, Reopen: func() (BondStore, error) { return mk("other") }, Crash: func() (BondStore, error) { return mk("back") }}, nil
	}}
}

func n1vRunBond(t *testing.T, name string) []string {
	t.Helper()
	log := &n1vLog{}
	rep := RunBondStoreConformance(n1vBondAdapter(log), []string{name})
	if len(rep.Checks) != 1 || rep.Checks[0].Status != "pass" {
		t.Fatalf("check %s did not pass: %+v", name, rep.Checks)
	}
	return log.get()
}

func TestN1vBondSettleRetryDrivesExactPlans(t *testing.T) {
	open := "commit store b open amt=40 ev= obs=1 at=1 sig=sig exp=none next=open moves=alice:debit:40,escrow:credit:40 open=40/alice"
	slash := func(ev string, obs, at, sig any) string {
		return fmt.Sprintf("commit store b slash amt=40 ev=%s obs=%v at=%v sig=%v exp=open next=slashed moves=escrow:debit:40,chal:credit:20,treasury:credit:20 split=40/20/0/20/chal/pool/treasury", ev, obs, at, sig)
	}
	n1vSameLines(t, n1vRunBond(t, "settle-retry-returns-the-stored-record"), []string{
		"deposit store alice 100",
		open,
		slash("ev-1", 2, 1, "sig"),
		slash("ev-1", 3, 77, "other"),
		slash("ev-2", 3, 1, "sig"),
		"commit store b release amt=40 ev= obs=3 at=1 sig=sig exp=open next=released moves=escrow:debit:40,alice:credit:40",
		"read store |alice",
		"read store |escrow",
		"read store |chal",
		"read store |treasury",
		"read store b|<nil>",
	})
}

func TestN1vBondHighWaterDrivesExactCommits(t *testing.T) {
	open := func(id string, obs string) string {
		return fmt.Sprintf("commit store %s open amt=10 ev= obs=%s at=1 sig=sig exp=none next=open moves=alice:debit:10,escrow:credit:10 open=10/alice", id, obs)
	}
	n1vSameLines(t, n1vRunBond(t, "time-high-water-only-moves-forward"), []string{
		"deposit store alice 100",
		open("a", "100"),
		open("b", "40"),
		"read store |<nil>",
		open("c", "NaN"),
		"read store |<nil>",
		open("d", "101"),
		"read store |<nil>",
	})
}

func TestN1vBondDepositsSplitEvenlyAcrossBothClients(t *testing.T) {
	want := []string{"read store |alice"}
	for i := 0; i < 8; i++ {
		want = append(want, "deposit store alice 1", "deposit other alice 1")
	}
	sort.Strings(want)
	got := n1vRunBond(t, "concurrent-deposits-lose-nothing")
	sort.Strings(got)
	n1vSameLines(t, got, want)
}

// ---- the profile's own readers ---------------------------------------------------------------------------------------------

type n1vStub struct{ read map[string]any }

func (s n1vStub) Read(map[string]any) (map[string]any, error)        { return s.read, nil }
func (s n1vStub) Deposit(string, float64) (float64, error)           { return 0, nil }
func (s n1vStub) Commit(map[string]any, float64) (map[string]any, error) { return nil, nil }

func TestN1vBondBalReadsOnlyAWellFormedBalance(t *testing.T) {
	cases := []struct {
		name string
		read map[string]any
		want any
	}{
		{"a balance", map[string]any{"balances": []any{[]any{"a", 7.0}}}, 7.0},
		{"no entries", map[string]any{"balances": []any{}}, 0.0},
		{"no balances at all", map[string]any{}, 0.0},
		{"a null balance", map[string]any{"balances": []any{[]any{"a", nil}}}, 0.0},
		{"a pair without a value", map[string]any{"balances": []any{[]any{"a"}}}, 0.0},
		{"an entry that is not a pair", map[string]any{"balances": []any{"x"}}, 0.0},
	}
	for _, c := range cases {
		got := bondBal(n1vStub{read: c.read}, "a")
		if !reflect.DeepEqual(got, []any{c.want}) {
			t.Fatalf("%s: got %#v, want %#v", c.name, got, []any{c.want})
		}
	}
}

func TestN1vBondStatusIsNoneWithoutABond(t *testing.T) {
	cases := []struct {
		name string
		read map[string]any
		want string
	}{
		{"open", map[string]any{"bond": map[string]any{"status": "open"}}, "open"},
		{"slashed", map[string]any{"bond": map[string]any{"status": "slashed"}}, "slashed"},
		{"absent", map[string]any{}, "none"},
		{"no status", map[string]any{"bond": map[string]any{}}, ""},
	}
	for _, c := range cases {
		if got := bondStatus(n1vStub{read: c.read}, "b"); got != c.want {
			t.Fatalf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
