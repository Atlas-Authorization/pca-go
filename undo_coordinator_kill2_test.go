package pca

import (
	"errors"
	"strings"
	"testing"
)

// n2vStore lets a test hand FinalizeDue a stale listing or fail one kind of listing.
type n2vStore struct {
	*ucStore
	stale     []map[string]any
	failState string
}

func (s *n2vStore) List(q UndoQuery) ([]map[string]any, error) {
	if s.failState != "" && q.State == s.failState {
		return nil, errors.New("list down")
	}
	if s.stale != nil && q.State == "open" {
		return s.stale, nil
	}
	return s.ucStore.List(q)
}

// n2vLedger panics on its first settle call and records every call.
type n2vLedger struct{ calls *[]string }

func (l n2vLedger) Commit(key, id string) (string, error) {
	*l.calls = append(*l.calls, key+"/"+id)
	if len(*l.calls) == 1 {
		panic("boom")
	}
	return "settled", nil
}

func (l n2vLedger) Release(key, id string, ev any) (string, error) {
	return l.Commit(key, id)
}

func (e *ucEnv) n2vOnlyOp() OperationRecord {
	e.t.Helper()
	if len(e.ops.m) != 1 {
		e.t.Fatalf("operation records: %d", len(e.ops.m))
	}
	for _, r := range e.ops.m {
		return r
	}
	return OperationRecord{}
}

func TestN2vOpenRecordFields(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	rec := e.rec(info.ID)
	for _, k := range []string{"v", "ver", "attempt", "converted", "pcactn", "state", "receipts"} {
		if _, has := rec[k]; !has {
			t.Errorf("record lacks %s", k)
		}
	}
	if undoInt(rec["v"]) != 1 || undoInt(rec["ver"]) != 0 || undoInt(rec["attempt"]) != 0 || rec["converted"] != false {
		t.Errorf("fields %v %v %v %v", rec["v"], rec["ver"], rec["attempt"], rec["converted"])
	}
	enc, ok := EncodePCActn(e.pc)
	if !ok || rec["pcactn"] != any(enc) {
		t.Errorf("pcactn not stored: %v", ok)
	}
	if len(rec["receipts"].([]any)) != 1 {
		t.Errorf("receipts %v", rec["receipts"])
	}
}

func TestN2vOpenRefusesBadCompensationAndMissingSigner(t *testing.T) {
	e := newUcEnv(t, nil)
	adm, _ := e.admit(false)
	adm.Compensation.Params = map[string]any{"x": make(chan int)}
	if _, err := e.c.Open(adm, nil); err == nil {
		t.Error("a compensation that is not JSON was opened")
	}
	e2 := newUcEnv(t, nil)
	adm2, _ := e2.admit(false)
	nosign := &UndoCoordinator{opts: e2.c.opts}
	_, err := nosign.Open(adm2, nil)
	var ue *UndoError
	if !errors.As(err, &ue) || ue.Code != "signer_missing" {
		t.Errorf("open without a signer: %v", err)
	}
	if got, _ := e2.store.MemoryUndoStore.Get(adm2.ID); got != nil {
		t.Error("a record was stored without a receipt")
	}
	info, _ := e2.open()
	_, err = nosign.apply(info.ID, map[string]any{"kind": "effect"}, nil)
	if !errors.As(err, &ue) || ue.Code != "signer_missing" {
		t.Errorf("apply without a signer: %v", err)
	}
	if _, has := e2.rec(info.ID)["effect"]; has {
		t.Error("an unsigned transition was stored")
	}
}

func TestN2vApplyReplayWritesNothing(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	r1, err := e.c.apply(info.ID, map[string]any{"kind": "effect"}, nil)
	if err != nil || !r1.Applied {
		t.Fatalf("first: %+v %v", r1, err)
	}
	n := e.store.replaces
	r2, err := e.c.apply(info.ID, map[string]any{"kind": "effect"}, nil)
	if err != nil || r2.Applied || r2.Code != "" || r2.Record == nil || e.store.replaces != n {
		t.Errorf("replay: %+v %v replaces %d->%d", r2, err, n, e.store.replaces)
	}
	if len(e.rec(info.ID)["receipts"].([]any)) != 2 {
		t.Errorf("receipts %v", e.rec(info.ID)["receipts"])
	}
}

func TestN2vMustErrorsAndRefusals(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	e.store.getErr = errors.New("db down")
	if _, err := e.c.must(info.ID, map[string]any{"kind": "effect"}); err == nil || err.Error() != "db down" {
		t.Errorf("store error: %v", err)
	}
	e.store.getErr = nil
	_, err := e.c.must(info.ID, map[string]any{"kind": "retry"})
	var ue *UndoError
	if !errors.As(err, &ue) || ue.Code != "invalid" || !strings.HasPrefix(ue.Message, "not_failed: ") {
		t.Errorf("refusal: %v", err)
	}
}

func TestN2vSettleBudgetPanicIsAlertedAndIsolated(t *testing.T) {
	var calls []string
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) { o.Budget = &UndoBudget{Ledger: n2vLedger{&calls}} })
	info, _ := e.open()
	if _, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k1", "id": "r1"}, {"key": "k2", "id": "r2"}}); err != nil {
		t.Fatal(err)
	}
	e.now = info.WindowEnd + 1
	ids, err := e.c.FinalizeDue()
	if err != nil || len(ids) != 1 || e.state(info.ID) != "finalized" {
		t.Fatalf("finalize: %v %v", ids, err)
	}
	ucEq(t, "calls", calls, []string{"k1/r1", "k2/r2"})
	ucEq(t, "codes", e.codes(), []string{UndoAlertEffectUnknown, UndoAlertBudgetSettleFailed})
	a := e.alerts[1]
	if a.Level != "warning" || a.Record != info.ID || a.Reason != "commit of k1/r1: boom" {
		t.Errorf("alert %+v", a)
	}
}

func TestN2vSettleBudgetWithoutALedger(t *testing.T) {
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) { o.Budget = nil })
	info, _ := e.open()
	if _, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k", "id": "r"}}); err != nil {
		t.Fatal(err)
	}
	e.now = info.WindowEnd + 1
	if ids, err := e.c.FinalizeDue(); err != nil || len(ids) != 1 {
		t.Fatalf("finalize: %v %v", ids, err)
	}
	ucEq(t, "codes", e.codes(), []string{UndoAlertEffectUnknown})
}

func TestN2vFinalizeDueSkipsStaleListings(t *testing.T) {
	e := newUcEnv(t, nil)
	a, _ := e.open()
	e.pc["n2v_nonce"] = "b"
	b, _ := e.open()
	if a.ID == b.ID {
		t.Fatalf("the two windows share an id")
	}
	staleA := e.rec(a.ID)
	e.now = b.WindowEnd + 1
	if a.WindowEnd > b.WindowEnd {
		e.now = a.WindowEnd + 1
	}
	if r, err := e.c.apply(a.ID, map[string]any{"kind": "finalize"}, nil); err != nil || !r.Applied {
		t.Fatalf("finalize a: %+v %v", r, err)
	}
	e.c.opts.Store = &n2vStore{ucStore: e.store, stale: []map[string]any{staleA, e.rec(b.ID)}}
	ids, err := e.c.FinalizeDue()
	if err != nil || len(ids) != 1 || ids[0] != b.ID {
		t.Fatalf("sweep: %v %v", ids, err)
	}
	ucEq(t, "codes", e.codes(), []string{UndoAlertEffectUnknown})
	if e.alerts[0].Record != b.ID {
		t.Errorf("alert for %s", e.alerts[0].Record)
	}
	ucEq(t, "notices", e.kinds(), []string{"opened", "opened", "finalized"})
}

func TestN2vRecoverReportsAFinalizeFailure(t *testing.T) {
	e := newUcEnv(t, nil)
	e.c.opts.Store = &n2vStore{ucStore: e.store, failState: "open"}
	if _, err := e.c.Recover(); err == nil || err.Error() != "list down" {
		t.Errorf("recover: %v", err)
	}
}

func TestN2vOnRevocation(t *testing.T) {
	// keep (default): the principal is told, the window stays open, only that grant's windows are touched
	e := newUcEnv(t, nil)
	info, _ := e.open()
	gref := undoStr(e.rec(info.ID), "grant_ref")
	if ids, err := e.c.OnRevocation("other-grant"); err != nil || len(ids) != 0 || len(e.alerts) != 0 {
		t.Errorf("another grant: %v %v %v", ids, err, e.alerts)
	}
	ids, err := e.c.OnRevocation(gref)
	if err != nil || len(ids) != 0 || e.state(info.ID) != "open" {
		t.Fatalf("keep: %v %v %s", ids, err, e.state(info.ID))
	}
	ucEq(t, "codes", e.codes(), []string{UndoAlertRevokedOpenWindow})
	if e.alerts[0].Level != "warning" || e.alerts[0].Record != info.ID ||
		e.alerts[0].Reason != "grant "+gref+" was revoked while this window is open; the principal can still undo it" {
		t.Errorf("alert %+v", e.alerts[0])
	}
	ucEq(t, "notices", e.kinds(), []string{"opened", UndoNoticeRevoked})
	if _, has := e.notices[1].Record["pcactn"]; has || e.notices[1].Record["id"] != any(info.ID) {
		t.Errorf("notice record %v", e.notices[1].Record)
	}

	// veto policy: the window is vetoed by the revocation
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	g2 := undoStr(e2.rec(i2.ID), "grant_ref")
	e2.policy = &UndoPolicy{OnRevocation: "veto"}
	ids, err = e2.c.OnRevocation(g2)
	if err != nil || len(ids) != 1 || ids[0] != i2.ID || e2.state(i2.ID) != "vetoed" || len(e2.alerts) != 0 {
		t.Fatalf("veto: %v %v %s %v", ids, err, e2.state(i2.ID), e2.alerts)
	}
	v := e2.rec(i2.ID)["veto"].(map[string]any)
	if v["via"] != "revocation" || v["by"] != g2 {
		t.Errorf("veto %v", v)
	}
	if ids, _ := e2.c.OnRevocation(g2); len(ids) != 0 {
		t.Errorf("a vetoed window was vetoed again: %v", ids)
	}

	// a grant that is no longer known has no policy to consult
	e3 := newUcEnv(t, nil)
	i3, _ := e3.open()
	g3 := undoStr(e3.rec(i3.ID), "grant_ref")
	e3.policy = &UndoPolicy{OnRevocation: "veto"}
	e3.grantNil = true
	ids, err = e3.c.OnRevocation(g3)
	if err != nil || len(ids) != 0 || e3.state(i3.ID) != "open" || len(e3.alerts) != 1 {
		t.Errorf("unknown grant: %v %v %s %v", ids, err, e3.state(i3.ID), e3.alerts)
	}

	// each failure is returned, not swallowed
	e4 := newUcEnv(t, nil)
	i4, _ := e4.open()
	g4 := undoStr(e4.rec(i4.ID), "grant_ref")
	e4.store.listErr = errors.New("list down")
	if _, err := e4.c.OnRevocation(g4); err == nil || err.Error() != "list down" {
		t.Errorf("list: %v", err)
	}
	e4.store.listErr = nil
	e4.grantErr = errors.New("kms down")
	if _, err := e4.c.OnRevocation(g4); err == nil || err.Error() != "kms down" {
		t.Errorf("resolve: %v", err)
	}
	e4.grantErr = nil
	e4.polErr = errors.New("policy down")
	if _, err := e4.c.OnRevocation(g4); err == nil || err.Error() != "policy down" {
		t.Errorf("policy: %v", err)
	}
	e4.polErr = nil
	e4.poke(i4.ID, func(r map[string]any) { r["pcactn"] = "not a pcactn" })
	if _, err := e4.c.OnRevocation(g4); err == nil {
		t.Error("an undecodable pcactn was accepted")
	}
}

func TestN2vCompensationOperationRecordAndResult(t *testing.T) {
	// success with a result
	e := newUcEnv(t, nil)
	id := e.vetoedWithEffect()
	var seen OperationRecord
	e.c.opts.Compensate = func(call UndoCompensationCall) (any, error) {
		seen = e.n2vOnlyOp()
		e.now += 7
		return "r", nil
	}
	res := e.c.Veto(id, UndoVetoBy{Operator: ucStrp("op")})
	if !res.OK || undoStr(res.Record, "state") != "compensated" {
		t.Fatalf("veto: %+v", res)
	}
	if seen.State != OpExecuting || seen.ExecutingAt != ucT0 {
		t.Errorf("while running: %+v", seen)
	}
	done := e.n2vOnlyOp()
	if done.State != OpCommitted || done.Result != any("r") || done.FinishedAt != ucT0+7 || done.ExecutingAt != ucT0 {
		t.Errorf("committed: %+v", done)
	}
	if res.Record["outcome"].(map[string]any)["result"] != any("r") {
		t.Errorf("outcome %v", res.Record["outcome"])
	}
	// success without a result records none
	e2 := newUcEnv(t, nil)
	id2 := e2.vetoedWithEffect()
	e2.c.opts.Compensate = func(UndoCompensationCall) (any, error) { return nil, nil }
	res2 := e2.c.Veto(id2, UndoVetoBy{Operator: ucStrp("op")})
	if !res2.OK || undoStr(res2.Record, "state") != "compensated" {
		t.Fatalf("veto 2: %+v", res2)
	}
	if _, has := res2.Record["outcome"].(map[string]any)["result"]; has {
		t.Errorf("outcome %v", res2.Record["outcome"])
	}
	// failure
	e3 := newUcEnv(t, nil)
	id3 := e3.vetoedWithEffect()
	e3.c.opts.Compensate = func(UndoCompensationCall) (any, error) {
		e3.now += 9
		return nil, errors.New("down")
	}
	e3.c.Veto(id3, UndoVetoBy{Operator: ucStrp("op")})
	if e3.state(id3) != "compensation_failed" {
		t.Fatalf("state %s", e3.state(id3))
	}
	f := e3.n2vOnlyOp()
	if f.State != OpFailed || !strings.Contains(f.Error, "down") || f.FinishedAt != ucT0+9 || f.ExecutingAt != ucT0 {
		t.Errorf("failed: %+v", f)
	}
}

func TestN2vCompensationOriginalResultAbsentWhenNoneReported(t *testing.T) {
	e := newUcEnv(t, nil)
	e.plan.Compensation.TargetParam = ""
	info, _ := e.open()
	if _, err := e.c.RecordEffect(info.ID, nil, false); err != nil {
		t.Fatal(err)
	}
	res := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")})
	if !res.OK || len(e.calls) != 1 {
		t.Fatalf("veto: %+v calls %d", res, len(e.calls))
	}
	if e.calls[0].HasOriginalResult || e.calls[0].OriginalResult != nil {
		t.Errorf("call %+v", e.calls[0])
	}
}

func TestN2vCompensationLostClaimReReadFails(t *testing.T) {
	e := newUcEnv(t, nil)
	id := e.vetoedWithEffect()
	e.c.must(id, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e.ops.denyFrom = OpPending
	e.ops.onDeny = func() { e.store.getErr = errors.New("get down") }
	if _, err := e.c.Compensate(id); err == nil || err.Error() != "get down" {
		t.Errorf("re-read after losing the claim: %v", err)
	}
	if len(e.calls) != 0 {
		t.Errorf("the compensator ran: %d", len(e.calls))
	}
}
