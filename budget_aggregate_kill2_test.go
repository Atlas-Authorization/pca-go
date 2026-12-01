package pca

import (
	"errors"
	"testing"
)

func TestL4AggregateKeyOfUnscopedIsNoKey(t *testing.T) {
	for _, acc := range []map[string]any{{}, {"scope": "session"}} {
		k, scoped, err := AggregateKeyOf(acc, nil)
		if k != "" || scoped || err != nil {
			t.Fatalf("%v: got %q %v %v", acc, k, scoped, err)
		}
	}
	if _, scoped, err := AggregateKeyOf(map[string]any{"scope": "org"}, nil); !scoped || err == nil {
		t.Fatalf("an org scope without its id is unbound: %v %v", scoped, err)
	}
}

type l4SnapFail struct{ BudgetLedger }

func (l4SnapFail) Durable() bool { return true }
func (l4SnapFail) Snapshot(string) (map[string]any, error) {
	return nil, errors.New("snapshot boom")
}

func TestL4AdmitAggregateReturnsSnapshotError(t *testing.T) {
	_, err := AdmitAggregateAction(l4SnapFail{}, AggregateAdmitArgs{
		IDs:          map[string]string{"principal": "alice"},
		Accumulators: []any{budSpend(nil)},
		Event:        budEv("e", 1, 1000),
		Verify:       func(map[string]any) (map[string]any, error) { return map[string]any{"allow": true}, nil },
	})
	if err == nil || err.Error() != "snapshot boom" {
		t.Fatalf("got %v", err)
	}
}

func TestL4AdmitAggregateReadsAccumulatesIntoThroughSchema(t *testing.T) {
	ledger, err := NewKvBudgetLedger(NewMemoryAtomicKV(), true)
	if err != nil {
		t.Fatal(err)
	}
	acc := map[string]any{"id": "spend", "agg": "sum", "sel": map[string]any{"accumulates_into": "usd"}, "win": map[string]any{"kind": "task"},
		"key": nil, "domain_max": 200, "holder": map[string]any{"kind": "site_local"}, "scope": "principal"}
	schema := map[string]any{"verbs": []any{map[string]any{"verb": "pay", "params": map[string]any{
		"amount": map[string]any{"type": "integer", "accumulates_into": []any{"usd"}}}}}}
	key, _, err := AggregateKeyOf(acc, map[string]string{"principal": "alice"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := ledger.Reserve(key, map[string]any{"event": budEv("e1", 30, 1000), "accumulators": []any{acc}, "schema": schema})
	if err != nil || r["outcome"] != "reserved" {
		t.Fatalf("reserve: %v %v", r, err)
	}
	if _, err := ledger.Commit(key, "e1"); err != nil {
		t.Fatal(err)
	}
	var seen map[string]any
	adm, err := AdmitAggregateAction(ledger, AggregateAdmitArgs{
		IDs: map[string]string{"principal": "alice"}, Accumulators: []any{acc}, Schema: schema, Event: budEv("e2", 5, 2000),
		Verify: func(st map[string]any) (map[string]any, error) { seen = st; return map[string]any{"allow": true}, nil },
	})
	if err != nil || !adm.Admitted {
		t.Fatalf("admit: %v %v", adm, err)
	}
	pre, _ := seen["spend"].(map[string]any)
	if jsF(pre["sum"]) != 30 {
		t.Fatalf("the committed 30 counts through the schema, got %v", seen)
	}
}

type l4Log struct {
	LedgerStore
	size    int
	outcome []string
	err     error
}

func (l *l4Log) Size() (int, error) { return l.size, nil }
func (l *l4Log) Append(expected int, commits []string) (map[string]any, error) {
	if l.err != nil {
		return nil, l.err
	}
	o := l.outcome[0]
	l.outcome = l.outcome[1:]
	l.size++
	return map[string]any{"outcome": o}, nil
}

func TestL4AnchorBudgetReleaseRetriesAConflictAndReturnsAppendError(t *testing.T) {
	log := &l4Log{outcome: []string{"conflict", "appended"}}
	i, err := AnchorBudgetRelease(log, map[string]any{"id": "x"})
	if err != nil || i != 1 || log.size != 2 {
		t.Fatalf("got %d %v size %d", i, err, log.size)
	}
	_, err = AnchorBudgetRelease(&l4Log{err: errors.New("append boom")}, map[string]any{"id": "x"})
	if err == nil || err.Error() != "append boom" {
		t.Fatalf("got %v", err)
	}
}
