package pca

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Lane k14: the budget and bond profile helpers, and the exact calls the checks drive.

// ---- budEvents, budTotal, budOutcome, bondTotal ----------------------------------------------------------------------------

func TestK14xBudEventsAcceptsBothSliceShapes(t *testing.T) {
	a, b := map[string]any{"id": "a"}, map[string]any{"id": "b"}
	got := budEvents(map[string]any{"events": []map[string]any{a, b}})
	if len(got) != 2 || got[0]["id"] != "a" || got[1]["id"] != "b" {
		t.Fatalf("a typed slice is returned as it is: %v", got)
	}
	got = budEvents(map[string]any{"events": []any{a, "not an event", b}})
	if len(got) != 2 || got[0]["id"] != "a" || got[1]["id"] != "b" {
		t.Fatalf("an untyped slice keeps its objects and drops the rest: %v", got)
	}
	if got := budEvents(map[string]any{"events": "x"}); got != nil {
		t.Fatalf("another shape has no events: %v", got)
	}
	if got := budEvents(map[string]any{}); got != nil {
		t.Fatalf("no events member: %v", got)
	}
}

type k14xSnapLedger struct{ snap map[string]any }

func (l k14xSnapLedger) Reserve(string, map[string]any) (map[string]any, error) { return nil, nil }
func (l k14xSnapLedger) Snapshot(string) (map[string]any, error)                { return l.snap, nil }
func (l k14xSnapLedger) Commit(string, string) (map[string]any, error)          { return nil, nil }
func (l k14xSnapLedger) Release(string, string, map[string]any) (map[string]any, error) {
	return nil, nil
}
func (l k14xSnapLedger) Start(string, string) (map[string]any, error)  { return nil, nil }
func (l k14xSnapLedger) Expire(string, float64) (map[string]any, error) { return nil, nil }
func (l k14xSnapLedger) Durable() bool                                  { return false }

func TestK14xBudTotalCountsEveryEventButTheReleasedOnes(t *testing.T) {
	ev := func(status string, amount float64) any {
		return map[string]any{"id": status, "status": status, "params": map[string]any{"amount": amount}}
	}
	l := k14xSnapLedger{snap: map[string]any{"events": []any{ev("reserved", 10), ev("released", 5), ev("committed", 20)}}}
	if got := budTotal(l, budK); got != 30 {
		t.Fatalf("total %v, want 30", got)
	}
}

func TestK14xBudOutcomeFailsOnAStoreError(t *testing.T) {
	if got := budOutcome(map[string]any{"outcome": "reserved"}, nil); got != "reserved" {
		t.Fatalf("outcome %q", got)
	}
	defer func() {
		if _, ok := recover().(profileFailure); !ok {
			t.Fatal("a store error is a failed check")
		}
	}()
	budOutcome(map[string]any{"outcome": "reserved"}, errors.New("store down"))
}

func TestK14xBondTotalSumsEveryAccount(t *testing.T) {
	s := n1vStub{read: map[string]any{"balances": []any{[]any{"a", 7.0}}}}
	if got := bondTotal(s); got != float64(7*len(bondAccounts)) {
		t.Fatalf("total %v, want %d", got, 7*len(bondAccounts))
	}
}

// ---- the calls the checks drive ---------------------------------------------------------------------------------------------

func TestK14xBudgetStartRulesDrivesExactCalls(t *testing.T) {
	k := budK
	n1vSameLines(t, n1vRunBudget(t, "start-rules"), []string{
		"reserve " + k + " a 10 exp=5",
		"reserve " + k + " b 10 exp=<nil>",
		"reserve " + k + " c 10 exp=<nil>",
		"start " + k + " ghost",
		"start " + k + " a",
		"start " + k + " a",
		"expire " + k + " 100",
		"commit " + k + " a",
		"start " + k + " a",
		"start " + k + " b",
		"release " + k + " b",
		"start " + k + " b",
	})
}

// k14xTLedger logs the time of every event a check reserves.
type k14xTLedger struct {
	BudgetLedger
	log *n1vLog
}

func (l *k14xTLedger) Reserve(key string, req map[string]any) (map[string]any, error) {
	ev, _ := req["event"].(map[string]any)
	p, _ := ev["params"].(map[string]any)
	l.log.add(fmt.Sprintf("reserve %s %v %v t=%v", key, ev["id"], p["amount"], ev["t"]))
	return l.BudgetLedger.Reserve(key, req)
}

func TestK14xBudgetCapCheckReservesAtTheStandardTime(t *testing.T) {
	log := &n1vLog{}
	yes := true
	ad := ProfileAdapter[BudgetLedger]{Name: "k14x", Durable: &yes, Create: func() (*ProfileHandle[BudgetLedger], error) {
		kv := NewMemoryAtomicKV()
		mk := func() (BudgetLedger, error) {
			l, err := NewKvBudgetLedger(kv, true)
			if err != nil {
				return nil, err
			}
			return &k14xTLedger{BudgetLedger: l, log: log}, nil
		}
		l, err := mk()
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BudgetLedger]{Store: l, Reopen: mk, Crash: mk}, nil
	}}
	name := "reservation-counts-at-once-and-cap-is-inclusive"
	rep := RunBudgetLedgerConformance(ad, []string{name})
	if len(rep.Checks) != 1 || rep.Checks[0].Status != "pass" {
		t.Fatalf("check did not pass: %+v", rep.Checks)
	}
	k := budK
	n1vSameLines(t, log.get(), []string{
		"reserve " + k + " a 150 t=1000",
		"reserve " + k + " b 51 t=1000",
		"reserve " + k + " c 50 t=1000",
	})
}

func TestK14xBondEmptyReadsTheUnknownBond(t *testing.T) {
	n1vSameLines(t, n1vRunBond(t, "empty-store-reads-empty"), []string{"read store nope|alice"})
}

func TestK14xBondDepositDrivesEveryRefusal(t *testing.T) {
	n1vSameLines(t, n1vRunBond(t, "deposit-validates-and-accumulates"), []string{
		"deposit store alice 2.5",
		"deposit store alice 0.5",
		"deposit store alice 0",
		"deposit store alice -1",
		"deposit store alice NaN",
		"deposit store alice +Inf",
		"deposit store  1",
		"read store |alice",
	})
}

func TestK14xBondRaceSameDrivesExactCommits(t *testing.T) {
	want := []string{
		"deposit store alice 100",
		"commit store b open amt=40 ev= obs=1 at=1 sig=sig exp=none next=open moves=alice:debit:40,escrow:credit:40 open=40/alice",
		"read store |alice",
		"read store |escrow",
		"read store b|<nil>",
	}
	for i := 0; i < 8; i++ {
		who := "other"
		if i%4 == 0 {
			who = "store"
		}
		want = append(want, fmt.Sprintf("commit %s b release amt=40 ev= obs=%d at=1 sig=sig exp=open next=released moves=escrow:debit:40,alice:credit:40", who, 10+i))
	}
	got := n1vRunBond(t, "racing-identical-settles-commit-once")
	if strings.Join(k14xSortedCopy(got), "\n") != strings.Join(k14xSortedCopy(want), "\n") {
		t.Fatalf("calls differ\n got: %s\nwant: %s", strings.Join(k14xSortedCopy(got), "\n      "), strings.Join(k14xSortedCopy(want), "\n      "))
	}
}

func k14xSortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}
