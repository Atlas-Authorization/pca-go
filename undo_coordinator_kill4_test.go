package pca

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// ---- the dispatcher notifier -----------------------------------------------------------------------------------------------

type p2xDisp struct {
	reqs  []StepUpRequest
	links []string
	out   []UndoDelivery
}

func (d *p2xDisp) NotifyAll(req StepUpRequest, link string) []UndoDelivery {
	d.reqs = append(d.reqs, req)
	d.links = append(d.links, link)
	return d.out
}

func p2xNoticeRecord(we int64) map[string]any {
	return map[string]any{
		"id": "u1", "action": map[string]any{"verb": "pay", "resource": "acct"}, "compensation": map[string]any{"verb": "refund"},
		"window_end": undoNum(we), "opened_at": undoNum(123), "render_digest": "rd1",
	}
}

func TestP2xDispatcherNoticeText(t *testing.T) {
	we := ucT0 + 900000
	until := time.UnixMilli(we).UTC().Format("2006-01-02T15:04:05.000Z")
	cases := []struct{ kind, want string }{
		{UndoNoticeOpened, "Already done: pay on acct. You can undo it until " + until + "."},
		{UndoNoticeVetoed, "Undo started for pay on acct."},
		{UndoNoticeCompensated, "Undone: pay on acct."},
		{UndoNoticeCompensationFailed, "UNDO FAILED for pay on acct: unknown. An operator has been alerted."},
		{UndoNoticeRevoked, "The agent's grant was revoked. pay on acct can still be undone until " + until + "."},
		{UndoNoticeFinalized, "Final: pay on acct can no longer be undone."},
	}
	for _, c := range cases {
		d := &p2xDisp{out: []UndoDelivery{{Kind: "slack", Delivered: true}}}
		ok, why := UndoNotifierFromDispatcher(d, UndoNotifierConfig{}).Notify(UndoNotice{Kind: c.kind, Record: p2xNoticeRecord(we)})
		if !ok || why != "" || len(d.reqs) != 1 {
			t.Fatalf("%s: %v %q %d", c.kind, ok, why, len(d.reqs))
		}
		r := d.reqs[0]
		if r.Reason != c.want || r.Lineage.Because != c.want {
			t.Errorf("%s: reason %q because %q", c.kind, r.Reason, r.Lineage.Because)
		}
		if r.ID != "undo:u1:"+c.kind || r.Verb != "pay" || r.Resource != "acct" || r.Tier != 3 || r.R != 0 || r.RequestedAt != 123 || r.GoalCommit != "" {
			t.Errorf("%s: request %+v", c.kind, r)
		}
		l := r.Lineage
		if l.GoalCommit != "" || l.GoalVerified || len(l.Chain) != 1 || l.Chain[0].Kind != "action" || l.Chain[0].Label != "pay acct" || l.Chain[0].Detail != "undo: refund" {
			t.Errorf("%s: lineage %+v", c.kind, l)
		}
	}
	// the failure reason comes from the outcome, only when it is a string
	failed := func(outcome any) string {
		rec := p2xNoticeRecord(we)
		if outcome != nil {
			rec["outcome"] = outcome
		}
		d := &p2xDisp{out: []UndoDelivery{{Delivered: true}}}
		UndoNotifierFromDispatcher(d, UndoNotifierConfig{}).Notify(UndoNotice{Kind: UndoNoticeCompensationFailed, Record: rec})
		return d.reqs[0].Reason
	}
	if got := failed(map[string]any{"reason": "boom"}); got != "UNDO FAILED for pay on acct: boom. An operator has been alerted." {
		t.Errorf("with a reason: %q", got)
	}
	if got := failed(map[string]any{}); got != "UNDO FAILED for pay on acct: unknown. An operator has been alerted." {
		t.Errorf("empty outcome: %q", got)
	}
	if got := failed(map[string]any{"reason": 5.0}); got != "UNDO FAILED for pay on acct: unknown. An operator has been alerted." {
		t.Errorf("non-string reason: %q", got)
	}
}

func TestP2xDispatcherRenderAndLink(t *testing.T) {
	we := ucT0 + 900000
	render := map[string]any{"summary": "s"}
	send := func(cfg UndoNotifierConfig, n UndoNotice) (StepUpRequest, string) {
		d := &p2xDisp{out: []UndoDelivery{{Delivered: true}}}
		UndoNotifierFromDispatcher(d, cfg).Notify(n)
		return d.reqs[0], d.links[0]
	}
	cfg := UndoNotifierConfig{InboxURL: "inbox", UndoURL: func(tok, id string) string { return "u://" + tok + "/" + id }}

	r, _ := send(cfg, UndoNotice{Kind: UndoNoticeOpened, Record: p2xNoticeRecord(we), Render: render})
	if r.Render["summary"] != "s" || r.RenderDigest != "rd1" {
		t.Errorf("render with digest: %+v", r)
	}
	noDigest := p2xNoticeRecord(we)
	delete(noDigest, "render_digest")
	r, _ = send(cfg, UndoNotice{Kind: UndoNoticeOpened, Record: noDigest, Render: render})
	if r.Render != nil || r.RenderDigest != "" {
		t.Errorf("render without a digest: %+v", r)
	}
	r, _ = send(cfg, UndoNotice{Kind: UndoNoticeOpened, Record: p2xNoticeRecord(we)})
	if r.Render != nil || r.RenderDigest != "" {
		t.Errorf("digest without a render: %+v", r)
	}

	if _, l := send(cfg, UndoNotice{Kind: UndoNoticeOpened, Record: p2xNoticeRecord(we), Token: "tok"}); l != "u://tok/u1" {
		t.Errorf("opened link %q", l)
	}
	if _, l := send(cfg, UndoNotice{Kind: UndoNoticeOpened, Record: p2xNoticeRecord(we)}); l != "inbox" {
		t.Errorf("opened without a token %q", l)
	}
	if _, l := send(cfg, UndoNotice{Kind: UndoNoticeVetoed, Record: p2xNoticeRecord(we), Token: "tok"}); l != "inbox" {
		t.Errorf("only the opened notice carries the undo link: %q", l)
	}
	if _, l := send(UndoNotifierConfig{InboxURL: "inbox"}, UndoNotice{Kind: UndoNoticeOpened, Record: p2xNoticeRecord(we), Token: "tok"}); l != "inbox" {
		t.Errorf("no UndoURL builder: %q", l)
	}
}

func TestP2xDispatcherDeliveryAnswer(t *testing.T) {
	n := func(out []UndoDelivery) (bool, string) {
		d := &p2xDisp{out: out}
		return UndoNotifierFromDispatcher(d, UndoNotifierConfig{}).Notify(UndoNotice{Kind: UndoNoticeVetoed, Record: p2xNoticeRecord(1)})
	}
	if ok, why := n([]UndoDelivery{{Kind: "a", Reason: "x"}, {Kind: "b", Delivered: true}}); !ok || why != "" {
		t.Errorf("a later channel delivered: %v %q", ok, why)
	}
	if ok, why := n([]UndoDelivery{{Kind: "slack", Reason: "down"}, {Kind: "sms"}}); ok || why != "slack: down; sms: not delivered" {
		t.Errorf("none delivered: %v %q", ok, why)
	}
	if ok, why := n(nil); ok || why != "no enabled channel" {
		t.Errorf("no channels: %v %q", ok, why)
	}
}

// ---- Open, HoldBudget, RecordEffect --------------------------------------------------------------------------------------------

type p2xFailNotifier struct{ before func() }

func (n p2xFailNotifier) Notify(UndoNotice) (bool, string) {
	n.before()
	return false, "no channel"
}

func TestP2xOpenSurfacesAFailingAbort(t *testing.T) {
	e := newUcEnv(t, nil)
	e.c.opts.Notifier = p2xFailNotifier{before: func() { e.store.getErr = errors.New("get down") }}
	adm, _ := e.admit(false)
	_, err := e.c.Open(adm, nil)
	if err == nil || err.Error() != "get down" {
		t.Fatalf("got %v", err)
	}
	if len(e.alerts) != 0 {
		t.Errorf("no alert before the record is aborted: %v", e.codes())
	}
}

func TestP2xHoldBudgetRecordVersionAndRetries(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	rec, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k1", "id": "r1"}})
	if err != nil || undoInt(rec["ver"]) != 1 {
		t.Fatalf("first hold: %v %v", err, rec["ver"])
	}
	b := rec["budget"].([]any)
	if len(b) != 1 || b[0].(map[string]any)["key"] != "k1" || b[0].(map[string]any)["id"] != "r1" {
		t.Errorf("budget %v", b)
	}
	if st := e.rec(info.ID); undoInt(st["ver"]) != 1 || len(st["budget"].([]any)) != 1 {
		t.Errorf("stored %v", st)
	}
	rec, err = e.c.HoldBudget(info.ID, []map[string]string{{"key": "k2", "id": "r2"}})
	if err != nil || undoInt(rec["ver"]) != 2 || len(rec["budget"].([]any)) != 2 || rec["budget"].([]any)[0].(map[string]any)["key"] != "k1" {
		t.Fatalf("second hold: %v %v", err, rec)
	}

	// one lost race: the returned record is the one that was stored
	e.store.replaces, e.store.replaceFalse = 0, 1
	rec, err = e.c.HoldBudget(info.ID, []map[string]string{{"key": "k3", "id": "r3"}})
	if err != nil || len(rec["budget"].([]any)) != 3 || len(e.rec(info.ID)["budget"].([]any)) != 3 || undoInt(e.rec(info.ID)["ver"]) != 3 || e.store.replaces != 2 {
		t.Fatalf("retry: %v %v replaces %d", err, rec, e.store.replaces)
	}

	// 63 lost races then a win on the 64th attempt
	e.store.replaces, e.store.replaceFalse = 0, 63
	if _, err = e.c.HoldBudget(info.ID, nil); err != nil || e.store.replaces != 64 {
		t.Fatalf("64th attempt: %v after %d", err, e.store.replaces)
	}
	// exactly 64 attempts, no more
	e.store.replaces, e.store.replaceFalse = 0, 1000
	_, err = e.c.HoldBudget(info.ID, nil)
	var ue *UndoError
	if !errors.As(err, &ue) || ue.Code != "conflict_exhausted" || e.store.replaces != 64 {
		t.Errorf("exhausted: %v after %d", err, e.store.replaces)
	}
	e.store.replaceFalse = 0

	e.store.getErr = errors.New("get down")
	if _, err = e.c.HoldBudget(info.ID, nil); err == nil || err.Error() != "get down" {
		t.Errorf("get error: %v", err)
	}
	e.store.getErr = nil
	e.store.replaces, e.store.errAt = 0, 1
	if _, err = e.c.HoldBudget(info.ID, nil); err == nil || err.Error() != "replace down" {
		t.Errorf("replace error: %v", err)
	}
	e.store.errAt = 0
}

func TestP2xHoldBudgetOnAVetoedRecord(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	if r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")}); !r.OK || undoStr(r.Record, "state") != "vetoed" {
		t.Fatalf("veto: %+v", r)
	}
	rec, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k", "id": "r"}})
	if err != nil || len(rec["budget"].([]any)) != 1 {
		t.Fatalf("a vetoed window still takes budget: %v %v", err, rec)
	}
}

func TestP2xRecordEffectErrorsAndResult(t *testing.T) {
	e := newUcEnv(t, nil)
	if _, err := e.c.RecordEffect("zz", nil, false); err == nil || !strings.Contains(err.Error(), "no undo record zz") {
		t.Errorf("unknown: %v", err)
	}
	info, _ := e.open()
	e.store.getErr = errors.New("get down")
	if _, err := e.c.RecordEffect(info.ID, nil, false); err == nil || err.Error() != "get down" {
		t.Errorf("store error: %v", err)
	}
	e.store.getErr = nil
	rec, err := e.c.RecordEffect(info.ID, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := rec["effect"].(map[string]any)["result"]; has {
		t.Errorf("no result was reported: %v", rec["effect"])
	}
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	rec, err = e2.c.RecordEffect(i2.ID, "payload", true)
	if err != nil || rec["effect"].(map[string]any)["result"] != "payload" {
		t.Errorf("reported result: %v %v", err, rec)
	}
	e3 := newUcEnv(t, nil)
	i3, _ := e3.open()
	rec, err = e3.c.RecordEffect(i3.ID, nil, true)
	if _, has := rec["effect"].(map[string]any)["result"]; err != nil || !has {
		t.Errorf("a reported null result is kept: %v %v", err, rec)
	}
}

// ---- helpers, veto internals ----------------------------------------------------------------------------------------------------

func TestP2xResultEventWithoutAndLooseEqualAndWithout(t *testing.T) {
	ev := undoResultEvent("compensated", "x", true)
	if len(ev) != 2 || ev["kind"] != "compensated" || ev["result"] != "x" {
		t.Errorf("with result: %v", ev)
	}
	ev = undoResultEvent("compensated", "x", false)
	if _, has := ev["result"]; has || len(ev) != 1 {
		t.Errorf("without a result: %v", ev)
	}
	out := undoWithout(map[string]any{"a": 1, "b": 2, "c": 3}, "b")
	if len(out) != 2 || out["a"] != 1 || out["c"] != 3 {
		t.Errorf("without: %v", out)
	}
	if !jsLooseEqual(float64(1), int64(1)) || !jsLooseEqual(2.5, 2.5) || jsLooseEqual(2.0, 3.0) {
		t.Error("numbers compare by value")
	}
	if jsLooseEqual(0.0, "x") || jsLooseEqual("x", 0.0) {
		t.Error("a number never equals a string")
	}
	if !jsLooseEqual("a", "a") || jsLooseEqual("a", "b") || !jsLooseEqual(nil, nil) {
		t.Error("non-numbers compare by identity")
	}
}

type p2xPanicGet struct {
	*ucStore
	armed bool
}

func (s *p2xPanicGet) Get(id string) (map[string]any, error) {
	if s.armed {
		panic("p2x boom")
	}
	return s.ucStore.Get(id)
}

func TestP2xVetoFailsClosedOnAPanic(t *testing.T) {
	var w *p2xPanicGet
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) {
		w = &p2xPanicGet{ucStore: o.Store.(*ucStore)}
		o.Store = w
	})
	info, _ := e.open()
	w.armed = true
	r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")})
	if r.OK || r.Code != "malformed" || r.Reason != "veto error (fail closed): p2x boom" {
		t.Errorf("got %+v", r)
	}
}

func TestP2xRelayedVetoAtZeroAndDirectVetoTime(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	e.poke(info.ID, func(r map[string]any) { r["opened_at"] = undoNum(-100) })
	at := int64(0)
	r := e.c.Veto(info.ID, UndoVetoBy{Token: info.Token, At: &at})
	if !r.OK || undoInt(r.Record["veto"].(map[string]any)["at"]) != 0 {
		t.Errorf("a relayed veto at time zero: %+v", r)
	}

	// a direct veto (fraud proof, revocation) is stamped with the current time
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	e2.now = ucT0 + 777
	if _, v, err := e2.c.RollbackOnSlash(k13xSlasher{settlement: map[string]any{"c": "1"}}, i2.ID); err != nil || !v.OK {
		t.Fatalf("slash: %v %+v", err, v)
	}
	if got := undoInt(e2.rec(i2.ID)["veto"].(map[string]any)["at"]); got != ucT0+777 {
		t.Errorf("direct veto time %d", got)
	}
}

func TestP2xAdmitFailsClosedOnAPanic(t *testing.T) {
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) {
		o.Policy = func(Operation, map[string]any) (*UndoPolicy, error) { panic("p2x policy") }
	})
	adm, why := e.admit(false)
	if adm != nil || why != "undo admission error (fail closed): p2x policy" {
		t.Errorf("got %v %q", adm, why)
	}
}

func TestP2xCompensationAllowedTreatsNilParamsAsEmpty(t *testing.T) {
	e := newUcEnv(t, nil)
	run := func(p map[string]any) (bool, string) {
		return e.c.compensationAllowed(e.pc, e.grant, Operation{Verb: "payments.send", Resource: "payments/acme", Params: p}, ucT0)
	}
	okNil, whyNil := run(nil)
	okEmpty, whyEmpty := run(map[string]any{})
	if okNil != okEmpty || whyNil != whyEmpty {
		t.Errorf("nil params: %v %q, empty params: %v %q", okNil, whyNil, okEmpty, whyEmpty)
	}
}
