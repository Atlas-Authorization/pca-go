package pca

import (
	"errors"
	"strings"
	"testing"
)

// k13xLedger answers every settle call with a fixed outcome and error and records the calls.
type k13xLedger struct {
	out   string
	err   error
	calls *[]string
}

func (l k13xLedger) Commit(key, id string) (string, error) {
	*l.calls = append(*l.calls, "commit "+key+"/"+id)
	return l.out, l.err
}

func (l k13xLedger) Release(key, id string, ev any) (string, error) {
	*l.calls = append(*l.calls, "release "+key+"/"+id)
	return l.out, l.err
}

func k13xSettleAlerts(e *ucEnv) []UndoAlert {
	var out []UndoAlert
	for _, a := range e.alerts {
		if a.Code == UndoAlertBudgetSettleFailed {
			out = append(out, a)
		}
	}
	return out
}

// k13xCommitRun holds one reservation and lets the window close, so the finalize sweep commits it.
func k13xCommitRun(t *testing.T, out string, err error) (*ucEnv, string, []string) {
	t.Helper()
	var calls []string
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) { o.Budget = &UndoBudget{Ledger: k13xLedger{out, err, &calls}} })
	info, _ := e.open()
	if _, herr := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k", "id": "r"}}); herr != nil {
		t.Fatal(herr)
	}
	e.now = info.WindowEnd + 1
	if ids, ferr := e.c.FinalizeDue(); ferr != nil || len(ids) != 1 {
		t.Fatalf("finalize: %v %v", ids, ferr)
	}
	return e, info.ID, calls
}

func TestK13xSettleBudgetOutcomes(t *testing.T) {
	for _, out := range []string{"settled", "replayed"} {
		e, _, calls := k13xCommitRun(t, out, nil)
		if len(calls) != 1 || calls[0] != "commit k/r" || len(k13xSettleAlerts(e)) != 0 {
			t.Fatalf("%s: calls %v alerts %+v", out, calls, e.alerts)
		}
	}
	e, id, _ := k13xCommitRun(t, "rejected", nil)
	got := k13xSettleAlerts(e)
	if len(got) != 1 || got[0].Level != "warning" || got[0].Record != id || got[0].Reason != "commit of k/r: rejected" {
		t.Fatalf("an unsettled outcome: %+v", got)
	}
	e, id, _ = k13xCommitRun(t, "", errors.New("ledger down"))
	got = k13xSettleAlerts(e)
	if len(got) != 1 || got[0].Level != "warning" || got[0].Record != id || got[0].Reason != "commit of k/r: ledger down" {
		t.Fatalf("a ledger error: %+v", got)
	}
	// an error wins over a settled outcome
	e, _, _ = k13xCommitRun(t, "settled", errors.New("ledger down"))
	got = k13xSettleAlerts(e)
	if len(got) != 1 || got[0].Reason != "commit of k/r: ledger down" {
		t.Fatalf("error with a settled outcome: %+v", got)
	}
}

func TestK13xReleaseWithoutEvidenceFunc(t *testing.T) {
	var calls []string
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) { o.Budget = &UndoBudget{Ledger: k13xLedger{"settled", nil, &calls}} })
	info, _ := e.open()
	if _, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k", "id": "r"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.Abort(info.ID, "never ran"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "release k/r" || len(k13xSettleAlerts(e)) != 0 {
		t.Fatalf("calls %v alerts %+v", calls, e.alerts)
	}
}

// k13xStore overrides Create: a fixed error, or a pass-through.
type k13xStore struct {
	*MemoryUndoStore
	createErr error
}

func (s *k13xStore) Create(rec map[string]any) (bool, map[string]any, error) {
	if s.createErr != nil {
		return false, nil, s.createErr
	}
	return s.MemoryUndoStore.Create(rec)
}

func TestK13xOpenSurfacesAStoreCreateError(t *testing.T) {
	sentinel := errors.New("k13x create down")
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) {
		o.Store = &k13xStore{MemoryUndoStore: NewMemoryUndoStore(), createErr: sentinel}
	})
	adm, _ := e.admit(false)
	if _, err := e.c.Open(adm, nil); err != sentinel {
		t.Fatalf("got %v", err)
	}
	if len(e.notices) != 0 {
		t.Errorf("a record that was not stored must not be announced: %v", e.kinds())
	}
}

func TestK13xOpenRefusesAnUnsignableToken(t *testing.T) {
	e := newUcEnv(t, nil)
	adm, _ := e.admit(false)
	adm.Grant = map[string]any{"issuer": "\xff"}
	_, err := e.c.Open(adm, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Fatalf("got %v", err)
	}
	if len(e.notices) != 0 {
		t.Errorf("no window may be announced without a token: %v", e.kinds())
	}
}

// k13xGet2 fails the second Get after it is armed: the settle step reads the record first, the refusal path reads it again.
type k13xGet2 struct {
	*ucStore
	armed bool
	n     int
}

func (s *k13xGet2) Get(id string) (map[string]any, error) {
	if s.armed {
		s.n++
		if s.n == 2 {
			return nil, errors.New("get down")
		}
	}
	return s.ucStore.Get(id)
}

func TestK13xCompensationRefusedSettleThenReadFails(t *testing.T) {
	var w *k13xGet2
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) {
		w = &k13xGet2{ucStore: o.Store.(*ucStore)}
		o.Store = w
	})
	id := e.vetoedNoCompensation()
	e.c.opts.Compensate = func(call UndoCompensationCall) (any, error) {
		e.poke(id, func(r map[string]any) { r["state"] = "open" })
		w.armed = true
		return "r", nil
	}
	if _, err := e.c.Compensate(id); err == nil || err.Error() != "get down" {
		t.Fatalf("got %v", err)
	}
}

type k13xSlasher struct {
	settlement map[string]any
	err        error
}

func (s k13xSlasher) SlashBond(claimID string) (map[string]any, error) { return s.settlement, s.err }

func TestK13xRollbackOnSlash(t *testing.T) {
	settlement := map[string]any{"claim": "c1", "amount": undoNum(5)}

	// the bond ledger refuses: nothing is vetoed
	sentinel := errors.New("k13x slash refused")
	e := newUcEnv(t, nil)
	s, v, err := e.c.RollbackOnSlash(k13xSlasher{err: sentinel}, "c1")
	if err != sentinel || s != nil || v.OK || v.Code != "" {
		t.Fatalf("slash error: %v %v %+v", s, err, v)
	}

	// a settlement with no stable encoding is returned with the error
	bad := map[string]any{"x": make(chan int)}
	s, v, err = e.c.RollbackOnSlash(k13xSlasher{settlement: bad}, "c1")
	if err == nil || s == nil || v.OK || v.Code != "" {
		t.Fatalf("unencodable settlement: %v %v %+v", s, err, v)
	}

	// the record the claim held is vetoed, by the fraud proof, with evidence bound to the settlement
	adm, _ := e.admit(false)
	info, oerr := e.c.Open(adm, &UndoBondRef{Ref: "claim-1", ChallengeEndsAt: adm.WindowEnd + 1000})
	if oerr != nil {
		t.Fatal(oerr)
	}
	s, v, err = e.c.RollbackOnSlash(k13xSlasher{settlement: settlement}, "claim-1")
	if err != nil || !v.OK || s["claim"] != "c1" || e.state(info.ID) != "vetoed" {
		t.Fatalf("rollback: %v %+v %v", err, v, s)
	}
	want, herr := HashCanonical(map[string]any{"d": "atlas-pca/undo-slash-ref/v1", "settlement": normalizeJSON(settlement)})
	if herr != nil {
		t.Fatal(herr)
	}
	vt := e.rec(info.ID)["veto"].(map[string]any)
	if vt["via"] != "fraud_proof" || vt["by"] != "claim-1" || vt["evidence"] != want {
		t.Fatalf("veto %v", vt)
	}

	// nothing is held for the bond and no record has that id
	e2 := newUcEnv(t, nil)
	s, v, err = e2.c.RollbackOnSlash(k13xSlasher{settlement: settlement}, "ghost")
	if err != nil || v.OK || v.Code != "unknown" || v.Reason != "no undo record for bond ghost" || s == nil {
		t.Fatalf("unknown: %v %+v", err, v)
	}

	// no record is held for the bond, but one has the claim's id: it is vetoed
	e3 := newUcEnv(t, nil)
	i3, _ := e3.open()
	_, v, err = e3.c.RollbackOnSlash(k13xSlasher{settlement: settlement}, i3.ID)
	if err != nil || !v.OK || e3.state(i3.ID) != "vetoed" {
		t.Fatalf("by id: %v %+v", err, v)
	}

	// the record is already closed: the veto is refused and the lost rollback is a critical alert
	e4 := newUcEnv(t, nil)
	i4, _ := e4.open()
	if _, aerr := e4.c.Abort(i4.ID, "done"); aerr != nil {
		t.Fatal(aerr)
	}
	_, v, err = e4.c.RollbackOnSlash(k13xSlasher{settlement: settlement}, i4.ID)
	if err != nil || v.OK || v.Reason == "" {
		t.Fatalf("closed: %v %+v", err, v)
	}
	last := e4.alerts[len(e4.alerts)-1]
	if last.Code != UndoAlertSlashAfterWindow || last.Level != "critical" || last.Record != i4.ID ||
		last.Reason != "the bond was slashed but the effect could not be rolled back: "+v.Reason {
		t.Fatalf("alert %+v", last)
	}

	// a store failure while looking for the record is returned with the settlement
	e5 := newUcEnv(t, nil)
	e5.store.listErr = errors.New("list down")
	s, v, err = e5.c.RollbackOnSlash(k13xSlasher{settlement: settlement}, "c")
	if err == nil || err.Error() != "list down" || s == nil || v.OK {
		t.Fatalf("list: %v %v", err, s)
	}
	e6 := newUcEnv(t, nil)
	e6.store.getErr = errors.New("get down")
	s, v, err = e6.c.RollbackOnSlash(k13xSlasher{settlement: settlement}, "c")
	if err == nil || err.Error() != "get down" || s == nil || v.OK {
		t.Fatalf("get: %v %v", err, s)
	}
}
