package pca

import (
	"errors"
	"strings"
	"testing"
)

// p1xLedger is a durable ledger whose Reserve / Start answer from scripts and which records what it was asked.
type p1xLedger struct {
	BudgetLedger
	reserve    []map[string]any
	reserveErr error
	reqs       []map[string]any
	releases   [][3]any
	releaseErr error
	start      []map[string]any
	startErr   error
	calls      int
}

func (l *p1xLedger) Durable() bool { return true }

func (l *p1xLedger) Reserve(key string, req map[string]any) (map[string]any, error) {
	l.calls++
	l.reqs = append(l.reqs, req)
	if l.reserveErr != nil {
		return nil, l.reserveErr
	}
	i := l.calls - 1
	if i >= len(l.reserve) {
		i = len(l.reserve) - 1
	}
	return l.reserve[i], nil
}

func (l *p1xLedger) Release(key, id string, ev map[string]any) (map[string]any, error) {
	l.releases = append(l.releases, [3]any{key, id, ev})
	if l.releaseErr != nil {
		return nil, l.releaseErr
	}
	return map[string]any{"outcome": "settled"}, nil
}

func (l *p1xLedger) Start(key, id string) (map[string]any, error) {
	if l.startErr != nil {
		return nil, l.startErr
	}
	o := l.start[0]
	l.start = l.start[1:]
	return o, nil
}

func p1xOut(outcome string) map[string]any { return map[string]any{"outcome": outcome} }

// two scoped accumulators in two scopes: keys sort as org/o1 then principal/alice
func p1xTwoScopeArgs() AggregateAdmitArgs {
	return AggregateAdmitArgs{
		IDs:          map[string]string{"principal": "alice", "org": "o1"},
		Accumulators: []any{budSpend(nil), budSpend(map[string]any{"id": "orgspend", "scope": "org"})},
		Event:        budEv("e", 1, 1000),
		Verify:       n4xAllow,
	}
}

func TestP1xAggregateKeyOfUnboundScopeNamesTheAccumulator(t *testing.T) {
	k, scoped, err := AggregateKeyOf(map[string]any{"scope": "org", "id": "a1"}, nil)
	var le *BudgetLedgerError
	if k != "" || !scoped || !errors.As(err, &le) || le.Code != "scope_unbound" || le.Message != "accumulator a1 is org-scoped but no org id was given" {
		t.Fatalf("got %q %v %v", k, scoped, err)
	}
}

func TestP1xAdmitAggregateSendsTheSchemaAndExpiry(t *testing.T) {
	l := &p1xLedger{reserve: []map[string]any{p1xOut("reserved")}}
	l.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	args := n4xAggArgs(n4xAllow)
	args.Schema = map[string]any{"verbs": []any{}}
	exp := int64(5000)
	args.ExpiresAt = &exp
	adm, err := AdmitAggregateAction(l, args)
	if err != nil || adm == nil || !adm.Admitted || len(l.reqs) != 1 {
		t.Fatalf("got %+v %v", adm, err)
	}
	req := l.reqs[0]
	if req["schema"] == nil {
		t.Fatalf("the schema must travel with the reservation: %v", req)
	}
	if req["expiresAt"] != jsNumber(5000) {
		t.Fatalf("the expiry must travel with the reservation: %v", req["expiresAt"])
	}
	// and when neither is given, neither is sent
	l2 := &p1xLedger{reserve: []map[string]any{p1xOut("reserved")}}
	l2.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	if _, err := AdmitAggregateAction(l2, n4xAggArgs(n4xAllow)); err != nil {
		t.Fatal(err)
	}
	if _, has := l2.reqs[0]["schema"]; has {
		t.Fatalf("no schema was given: %v", l2.reqs[0])
	}
	if _, has := l2.reqs[0]["expiresAt"]; has {
		t.Fatalf("no expiry was given: %v", l2.reqs[0])
	}
}

func TestP1xAdmitAggregateReturnsAReserveError(t *testing.T) {
	boom := errors.New("reserve boom")
	l := &p1xLedger{reserveErr: boom}
	l.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	adm, err := AdmitAggregateAction(l, n4xAggArgs(n4xAllow))
	if adm != nil || err != boom {
		t.Fatalf("got %v %v", adm, err)
	}
}

func TestP1xAdmitAggregateReleasesWhatWasReservedBeforeARefusal(t *testing.T) {
	l := &p1xLedger{reserve: []map[string]any{p1xOut("reserved"), {"outcome": "over_cap", "acc": "orgspend", "post": 7, "cap": 5}}}
	l.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	adm, err := AdmitAggregateAction(l, p1xTwoScopeArgs())
	if err != nil || adm == nil || adm.Admitted || !strings.HasPrefix(adm.Reason, "aggregate: over_cap: ") {
		t.Fatalf("got %+v %v", adm, err)
	}
	if len(l.releases) != 1 || l.releases[0][0] != "org/o1" || l.releases[0][1] != "e" {
		t.Fatalf("the first reservation is released once: %v", l.releases)
	}
	if got, _ := l.releases[0][2].(map[string]any); got != nil {
		t.Fatalf("an admission release carries no evidence: %v", got)
	}
}

func TestP1xAdmitAggregateReturnsAReleaseError(t *testing.T) {
	boom := errors.New("release boom")
	l := &p1xLedger{reserve: []map[string]any{p1xOut("reserved"), p1xOut("over_cap")}, releaseErr: boom}
	l.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	adm, err := AdmitAggregateAction(l, p1xTwoScopeArgs())
	if adm != nil || err != boom {
		t.Fatalf("got %v %v", adm, err)
	}
}

func TestP1xAdmitAggregateStopsAtTheFirstConflict(t *testing.T) {
	// attempt 1: the first key conflicts, so the second is not tried; attempt 2 reserves both
	l := &p1xLedger{reserve: []map[string]any{p1xOut("conflict"), p1xOut("reserved"), p1xOut("reserved")}}
	l.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	adm, err := AdmitAggregateAction(l, p1xTwoScopeArgs())
	if err != nil || adm == nil || !adm.Admitted || len(adm.Reservations) != 2 || l.calls != 3 {
		t.Fatalf("got %+v %v calls=%d", adm, err, l.calls)
	}
}

func TestP1xAdmitAggregateNamesAReplayedReservation(t *testing.T) {
	l := &p1xLedger{reserve: []map[string]any{{"outcome": "replayed", "status": "committed"}}}
	l.BudgetLedger = n4xAggLedger(t, "reserved").BudgetLedger
	adm, err := AdmitAggregateAction(l, n4xAggArgs(n4xAllow))
	if err != nil || adm == nil || adm.Admitted || adm.Reason != "aggregate: already committed" {
		t.Fatalf("got %+v %v", adm, err)
	}
}

func TestP1xStartAggregate(t *testing.T) {
	rs := []AggregateReservation{{Key: "k1", ID: "e"}, {Key: "k2", ID: "e"}}
	boom := errors.New("start boom")
	if ok, err := StartAggregate(&p1xLedger{startErr: boom}, rs); ok || err != boom {
		t.Fatalf("an error is returned: %v %v", ok, err)
	}
	if ok, err := StartAggregate(&p1xLedger{start: []map[string]any{p1xOut("settled"), p1xOut("replayed")}}, rs); !ok || err != nil {
		t.Fatalf("settled and replayed both count: %v %v", ok, err)
	}
	if ok, err := StartAggregate(&p1xLedger{start: []map[string]any{p1xOut("settled"), p1xOut("conflict")}}, rs); ok || err != nil {
		t.Fatalf("any other outcome stops: %v %v", ok, err)
	}
	if ok, err := StartAggregate(&p1xLedger{start: []map[string]any{p1xOut("refused")}}, rs); ok || err != nil {
		t.Fatalf("the first refusal stops: %v %v", ok, err)
	}
}

func TestP1xSettleAggregatePassesTheEvidenceToTheRelease(t *testing.T) {
	l := &p1xLedger{}
	ev := map[string]any{"sig": "s"}
	out, err := SettleAggregate(l, []AggregateReservation{{Key: "k1", ID: "e"}}, "released", func(r AggregateReservation) map[string]any { return ev })
	if err != nil || len(out) != 1 || len(l.releases) != 1 || l.releases[0][0] != "k1" {
		t.Fatalf("got %v %v %v", out, err, l.releases)
	}
	if got, _ := l.releases[0][2].(map[string]any); got["sig"] != "s" {
		t.Fatalf("the evidence for the reservation is handed to the release: %v", l.releases[0][2])
	}
}

type p1xLog struct {
	LedgerStore
	sizeErr   error
	appendErr error
	conflict  bool
}

func (l *p1xLog) Size() (int, error) { return 3, l.sizeErr }
func (l *p1xLog) Append(expected int, commits []string) (map[string]any, error) {
	if l.appendErr != nil {
		return nil, l.appendErr
	}
	if l.conflict {
		return p1xOut("conflict"), nil
	}
	return p1xOut("appended"), nil
}

func TestP1xAnchorBudgetReleaseErrorsReturnIndexZero(t *testing.T) {
	rel := map[string]any{"id": "x"}
	boom := errors.New("size boom")
	if i, err := AnchorBudgetRelease(&p1xLog{sizeErr: boom}, rel); i != 0 || err != boom {
		t.Fatalf("size error: %d %v", i, err)
	}
	boom = errors.New("append boom")
	if i, err := AnchorBudgetRelease(&p1xLog{appendErr: boom}, rel); i != 0 || err != boom {
		t.Fatalf("append error: %d %v", i, err)
	}
	if i, err := AnchorBudgetRelease(&p1xLog{conflict: true}, rel); i != 0 || err == nil {
		t.Fatalf("exhausted: %d %v", i, err)
	}
	if i, err := AnchorBudgetRelease(&p1xLog{}, rel); i != 3 || err != nil {
		t.Fatalf("anchored at the tail: %d %v", i, err)
	}
	if i, err := AnchorBudgetRelease(&p1xLog{}, map[string]any{"x": killLoneSurrogate}); i != 0 || err == nil {
		t.Fatalf("an unhashable release: %d %v", i, err)
	}
}
