package pca

import (
	"errors"
	"testing"
)

// n4xLedger is a real durable ledger whose Reserve answers from a script.
type n4xLedger struct {
	BudgetLedger
	outcomes []string
	calls    int
}

func (l *n4xLedger) Reserve(key string, req map[string]any) (map[string]any, error) {
	i := l.calls
	l.calls++
	if i >= len(l.outcomes) {
		i = len(l.outcomes) - 1
	}
	return map[string]any{"outcome": l.outcomes[i]}, nil
}

func n4xAggLedger(t *testing.T, outcomes ...string) *n4xLedger {
	t.Helper()
	real, err := NewKvBudgetLedger(NewMemoryAtomicKV(), true)
	if err != nil {
		t.Fatal(err)
	}
	return &n4xLedger{BudgetLedger: real, outcomes: outcomes}
}

func n4xAggArgs(verify func(map[string]any) (map[string]any, error)) AggregateAdmitArgs {
	return AggregateAdmitArgs{IDs: map[string]string{"principal": "alice"}, Accumulators: []any{budSpend(nil)}, Event: budEv("e", 1, 1000), Verify: verify}
}

func n4xAllow(map[string]any) (map[string]any, error) { return map[string]any{"allow": true}, nil }

func TestN4xAggregateKeyOfBadIDStaysScoped(t *testing.T) {
	k, scoped, err := AggregateKeyOf(map[string]any{"scope": "principal"}, map[string]string{"principal": ""})
	var le *BudgetLedgerError
	if k != "" || !scoped || !errors.As(err, &le) || le.Code != "invalid" {
		t.Fatalf("got %q %v %v", k, scoped, err)
	}
}

// A scope id the ledger rejects is an error, not an unbound-scope refusal.
func TestN4xAdmitAggregateBadScopeIDIsAnError(t *testing.T) {
	args := n4xAggArgs(n4xAllow)
	args.IDs = map[string]string{"principal": ""}
	adm, err := AdmitAggregateAction(n4xAggLedger(t, "reserved"), args)
	var le *BudgetLedgerError
	if adm != nil || !errors.As(err, &le) || le.Code != "invalid" {
		t.Fatalf("got %v %v", adm, err)
	}
}

func TestN4xAdmitAggregateVerifierErrorIsReturned(t *testing.T) {
	boom := errors.New("verify boom")
	adm, err := AdmitAggregateAction(n4xAggLedger(t, "reserved"), n4xAggArgs(func(map[string]any) (map[string]any, error) { return nil, boom }))
	if adm != nil || err != boom {
		t.Fatalf("got %v %v", adm, err)
	}
}

func TestN4xAdmitAggregateRetriesAConflict(t *testing.T) {
	l := n4xAggLedger(t, "conflict", "reserved")
	adm, err := AdmitAggregateAction(l, n4xAggArgs(n4xAllow))
	if err != nil || adm == nil || !adm.Admitted || len(adm.Reservations) != 1 || l.calls != 2 {
		t.Fatalf("got %+v %v calls=%d", adm, err, l.calls)
	}
}

func TestN4xAdmitAggregateHonoursMaxAttempts(t *testing.T) {
	l := n4xAggLedger(t, "conflict")
	args := n4xAggArgs(n4xAllow)
	args.MaxAttempts = 2
	adm, err := AdmitAggregateAction(l, args)
	var le *BudgetLedgerError
	if adm != nil || !errors.As(err, &le) || le.Code != "conflict_exhausted" || l.calls != 2 {
		t.Fatalf("got %v %v calls=%d", adm, err, l.calls)
	}
}

func TestN4xSettleAggregateRefusesAnUnknownStatus(t *testing.T) {
	out, err := SettleAggregate(n4xAggLedger(t, "reserved"), []AggregateReservation{{Key: "principal/alice", ID: "e"}}, "bogus", nil)
	if out != nil || err == nil || err.Error() != "settleAggregate: status must be committed or released" {
		t.Fatalf("got %v %v", out, err)
	}
}

// The anchor retries 64 times: the 64th attempt may still succeed, a 65th is never made.
func TestN4xAnchorBudgetReleaseAttemptBound(t *testing.T) {
	conflicts := func(n int) []string {
		o := make([]string, n)
		for i := range o {
			o[i] = "conflict"
		}
		return o
	}
	log := &l4Log{outcome: append(conflicts(63), "appended")}
	if i, err := AnchorBudgetRelease(log, map[string]any{"id": "x"}); err != nil || i != 63 {
		t.Fatalf("63 conflicts then success: %d %v", i, err)
	}
	log = &l4Log{outcome: append(conflicts(64), "appended")}
	_, err := AnchorBudgetRelease(log, map[string]any{"id": "x"})
	var le *BudgetLedgerError
	if !errors.As(err, &le) || le.Code != "conflict_exhausted" {
		t.Fatalf("64 conflicts: %v", err)
	}
}
