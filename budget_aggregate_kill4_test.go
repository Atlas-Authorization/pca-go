package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestK1xAdmitAggregateRequiresAVerifier(t *testing.T) {
	args := n4xAggArgs(nil)
	args.Accumulators = []any{budSpend(map[string]any{"scope": "session"})}
	adm, err := AdmitAggregateAction(nil, args)
	if adm != nil || err == nil || err.Error() != "admitAggregateAction: a verifier is required" {
		t.Fatalf("got %v %v", adm, err)
	}
}

func TestK1xAdmitAggregateDefaultsTo256Attempts(t *testing.T) {
	l := n4xAggLedger(t, "conflict")
	adm, err := AdmitAggregateAction(l, n4xAggArgs(n4xAllow))
	var le *BudgetLedgerError
	if adm != nil || !errors.As(err, &le) || le.Code != "conflict_exhausted" || l.calls != 256 {
		t.Fatalf("got %v %v calls=%d", adm, err, l.calls)
	}
}

func TestK1xAdmitAggregateReturnsAnUnreadablePreState(t *testing.T) {
	args := n4xAggArgs(n4xAllow)
	args.Event = budEv("e", 1, 1.5) // the event time is not an integer
	adm, err := AdmitAggregateAction(n4xAggLedger(t, "reserved"), args)
	if adm != nil || err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("got %v %v", adm, err)
	}
}
