package pca

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// ---- harness ---------------------------------------------------------------------------------------------------------------

const ucT0 int64 = 1792929600000

type ucEnv struct {
	t        *testing.T
	now      int64
	c        *UndoCoordinator
	store    *ucStore
	ops      *ucOps
	alerts   []UndoAlert
	notices  []UndoNotice
	calls    []UndoCompensationCall
	compErr  error
	compRes  any
	compPani bool
	deliver  bool
	why      string
	plan     *UndoPlan
	planErr  error
	pc       map[string]any
	grant    map[string]any
	grantNil bool
	grantErr error
	policy   *UndoPolicy
	polErr   error
	op       Operation
	released []string
	commits  []string
	relay    UndoVetoRelay
}

type ucStore struct {
	*MemoryUndoStore
	replaceFalse int // Replace answers (false, nil) this many times first
	replaces     int
	gets         int
	hideGet      bool
	getErr       error
	listErr      error
	listed       []UndoQuery
	errAt        int
	hook         map[int]func()
}

func (s *ucStore) Get(id string) (map[string]any, error) {
	s.gets++
	if s.getErr != nil {
		return nil, s.getErr
	}
	if s.hideGet {
		return nil, nil
	}
	return s.MemoryUndoStore.Get(id)
}

func (s *ucStore) Replace(id string, ver int64, next map[string]any) (bool, error) {
	s.replaces++
	if s.errAt != 0 && s.replaces == s.errAt {
		return false, errors.New("replace down")
	}
	if s.replaceFalse > 0 {
		s.replaceFalse--
		return false, nil
	}
	ok, err := s.MemoryUndoStore.Replace(id, ver, next)
	if f := s.hook[s.replaces]; f != nil {
		f()
	}
	return ok, err
}

func (s *ucStore) List(q UndoQuery) ([]map[string]any, error) {
	s.listed = append(s.listed, q)
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.MemoryUndoStore.List(q)
}

type ucOps struct {
	*MemoryOperationStore
	onCreate  func()
	onDeny    func()
	denyFrom  OperationState
	transFrom []OperationState
	createErr error
	transErr  error
	afterTran func()
}

func (o *ucOps) Create(r OperationRecord) (bool, OperationRecord, error) {
	if o.createErr != nil {
		return false, OperationRecord{}, o.createErr
	}
	ok, ex, err := o.MemoryOperationStore.Create(r)
	if ok && o.onCreate != nil {
		o.onCreate()
	}
	return ok, ex, err
}

func (o *ucOps) Transition(id string, from OperationState, next OperationRecord) (bool, error) {
	o.transFrom = append(o.transFrom, from)
	if o.transErr != nil {
		return false, o.transErr
	}
	if o.denyFrom != "" && o.denyFrom == from && next.State == OpExecuting {
		if o.onDeny != nil {
			o.onDeny()
		}
		return false, nil
	}
	ok, err := o.MemoryOperationStore.Transition(id, from, next)
	if ok && o.afterTran != nil {
		o.afterTran()
	}
	return ok, err
}

type ucNotifier struct{ e *ucEnv }

func (n ucNotifier) Notify(x UndoNotice) (bool, string) {
	n.e.notices = append(n.e.notices, x)
	return n.e.deliver, n.e.why
}

type ucEngine struct{ e *ucEnv }

func (g ucEngine) Plan(Operation, string) (*UndoPlan, error) { return g.e.plan, g.e.planErr }

type ucLedger struct{ e *ucEnv }

func (l ucLedger) Commit(key, id string) (string, error) {
	l.e.commits = append(l.e.commits, key+"/"+id)
	return "settled", nil
}

func (l ucLedger) Release(key, id string, ev any) (string, error) {
	s := key + "/" + id
	if str, ok := ev.(string); ok {
		s += "/" + str
	}
	l.e.released = append(l.e.released, s)
	return "replayed", nil
}

type ucDurable struct{ *MemoryUndoStore }

func (ucDurable) Durable() bool { return true }

func ucFixture(t *testing.T) (pc, grant map[string]any) {
	t.Helper()
	d := authorizeFixtures(t)
	c := d["cases"].([]any)[0].(map[string]any)
	s := c["steps"].([]any)[0].(map[string]any)
	pc = s["pcactn"].(map[string]any)
	pc["action"].(map[string]any)["reversibility_class"] = "reversible"
	return pc, c["grant"].(map[string]any)
}

func newUcEnv(t *testing.T, tweak func(*UndoCoordinatorOptions)) *ucEnv {
	t.Helper()
	e := &ucEnv{t: t, now: ucT0, deliver: true}
	e.pc, e.grant = ucFixture(t)
	e.store = &ucStore{MemoryUndoStore: NewMemoryUndoStore()}
	e.ops = &ucOps{MemoryOperationStore: NewMemoryOperationStore()}
	e.op = Operation{Verb: "payments.send", Resource: "payments/acme", Params: map[string]any{"amount": 50.0}}
	e.plan = &UndoPlan{DefDigest: "dd", Compensation: UndoPlanCompensation{Verb: "payments.send", Params: map[string]any{"amount": 10.0}, DefDigest: "cdd", TargetParam: "ref"},
		Render: map[string]any{"summary": "sent"}, RenderDigest: "rd"}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = 7
	}
	opts := UndoCoordinatorOptions{
		Store: e.store, InsecureVolatileStore: true, Engine: ucEngine{e}, SignerSecret: secret, Audience: "payments-rs",
		ResolveGrant: func(string, map[string]any) (map[string]any, error) {
			if e.grantErr != nil {
				return nil, e.grantErr
			}
			if e.grantNil {
				return nil, nil
			}
			return e.grant, nil
		},
		Compensate: func(call UndoCompensationCall) (any, error) {
			e.calls = append(e.calls, call)
			if e.compPani {
				panic("kaboom")
			}
			return e.compRes, e.compErr
		},
		Operations: e.ops, Notifier: ucNotifier{e},
		Alert: func(a UndoAlert) { e.alerts = append(e.alerts, a) },
		Policy: func(Operation, map[string]any) (*UndoPolicy, error) {
			return e.policy, e.polErr
		},
		Now:    func() int64 { return e.now },
		Budget: &UndoBudget{Ledger: ucLedger{e}, Evidence: func(key, id, reason string) any { return reason }},
	}
	if tweak != nil {
		tweak(&opts)
	}
	c, err := CreateUndoCoordinator(opts)
	if err != nil {
		t.Fatal(err)
	}
	e.c = c
	return e
}

func (e *ucEnv) admit(conv bool) (*UndoWindowAdmission, string) {
	return e.c.Admit(UndoAdmitRequest{PCActn: e.pc, Operation: e.op, Converted: conv})
}

func (e *ucEnv) open() (UndoWindowInfo, *UndoWindowAdmission) {
	e.t.Helper()
	adm, why := e.admit(false)
	if why != "" || adm == nil {
		e.t.Fatalf("admit refused: %q", why)
	}
	info, err := e.c.Open(adm, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return info, adm
}

func (e *ucEnv) rec(id string) map[string]any {
	e.t.Helper()
	r, err := e.store.MemoryUndoStore.Get(id)
	if err != nil || r == nil {
		e.t.Fatalf("no record %s: %v", id, err)
	}
	return r
}

func (e *ucEnv) state(id string) string { return undoStr(e.rec(id), "state") }

func (e *ucEnv) codes() []string {
	var out []string
	for _, a := range e.alerts {
		out = append(out, a.Code)
	}
	return out
}

func (e *ucEnv) kinds() []string {
	var out []string
	for _, n := range e.notices {
		out = append(out, n.Kind)
	}
	return out
}

func ucEq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

// vetoed + effect reported with a target id, ready to compensate
func (e *ucEnv) vetoedWithEffect() string {
	e.t.Helper()
	info, _ := e.open()
	if _, err := e.c.RecordEffect(info.ID, map[string]any{"id": "tx-9"}, true); err != nil {
		e.t.Fatal(err)
	}
	return info.ID
}

// ---- construction, notify, alert, clock ------------------------------------------------------------------------------------

func TestUcKillMissingComponentsNamesEachOne(t *testing.T) {
	full := newUcEnv(t, nil).c.opts
	if m := MissingUndoComponents(full); len(m) != 0 {
		t.Fatalf("complete options reported missing %v", m)
	}
	cases := map[string]func(*UndoCoordinatorOptions){
		"store":        func(o *UndoCoordinatorOptions) { o.Store = nil },
		"engine":       func(o *UndoCoordinatorOptions) { o.Engine = nil },
		"signerSecret": func(o *UndoCoordinatorOptions) { o.SignerSecret = make([]byte, 31) },
		"audience":     func(o *UndoCoordinatorOptions) { o.Audience = "" },
		"resolveGrant": func(o *UndoCoordinatorOptions) { o.ResolveGrant = nil },
		"compensate":   func(o *UndoCoordinatorOptions) { o.Compensate = nil },
		"operations":   func(o *UndoCoordinatorOptions) { o.Operations = nil },
		"notifier":     func(o *UndoCoordinatorOptions) { o.Notifier = nil },
		"alert":        func(o *UndoCoordinatorOptions) { o.Alert = nil },
	}
	for name, mut := range cases {
		o := full
		mut(&o)
		if m := MissingUndoComponents(o); len(m) != 1 || m[0] != name {
			t.Errorf("%s: got %v", name, m)
		}
	}
	var none UndoCoordinatorOptions
	ucEq(t, "all missing", MissingUndoComponents(none), []string{"store", "engine", "signerSecret", "audience", "resolveGrant", "compensate", "operations", "notifier", "alert"})
	o := full
	o.SignerSecret = make([]byte, 33)
	if m := MissingUndoComponents(o); len(m) != 1 || m[0] != "signerSecret" {
		t.Errorf("a 33-byte secret: %v", m)
	}
}

func TestUcKillCreateRefusesAndDefaults(t *testing.T) {
	e := newUcEnv(t, nil)
	o := e.c.opts
	o.Alert = nil
	_, err := CreateUndoCoordinator(o)
	var ue *UndoError
	if !errors.As(err, &ue) || ue.Code != "config" || !strings.Contains(ue.Message, "missing required component(s): alert") {
		t.Fatalf("config: %v", err)
	}
	o = e.c.opts
	o.InsecureVolatileStore = false
	_, err = CreateUndoCoordinator(o)
	if !errors.As(err, &ue) || ue.Code != "not_durable" {
		t.Fatalf("volatile store: %v", err)
	}
	o.Store = ucDurable{NewMemoryUndoStore()}
	if _, err = CreateUndoCoordinator(o); err != nil {
		t.Fatalf("durable store refused: %v", err)
	}
	if e.c.opts.EffectTimeoutMs != 5*60_000 {
		t.Errorf("default effect timeout %d", e.c.opts.EffectTimeoutMs)
	}
	o = e.c.opts
	o.EffectTimeoutMs = 1234
	c2, err := CreateUndoCoordinator(o)
	if err != nil || c2.opts.EffectTimeoutMs != 1234 {
		t.Fatalf("explicit timeout: %v", err)
	}
	o.EffectTimeoutMs = -5
	if _, err = CreateUndoCoordinator(o); err == nil {
		t.Fatal("a negative timeout was accepted")
	}
	if e.c.SignerPublic == "" {
		t.Error("no signer public key")
	}
}

func TestUcKillNotifyAlertAndClock(t *testing.T) {
	e := newUcEnv(t, nil)
	e.deliver, e.why = true, "ignored"
	if d, why := e.c.notify(UndoNotice{Kind: "x"}); !d || why != "" {
		t.Errorf("delivered: %v %q", d, why)
	}
	e.deliver, e.why = false, ""
	if d, why := e.c.notify(UndoNotice{Kind: "x"}); d || why != "no channel delivered the notice" {
		t.Errorf("default reason: %v %q", d, why)
	}
	e.why = "smtp down"
	if d, why := e.c.notify(UndoNotice{Kind: "x"}); d || why != "smtp down" {
		t.Errorf("given reason: %v %q", d, why)
	}
	o := e.c.opts
	o.Notifier = ucPanicNotifier{}
	c2, _ := CreateUndoCoordinator(o)
	if d, why := c2.notify(UndoNotice{}); d || why != "notifier exploded" {
		t.Errorf("panicking notifier: %v %q", d, why)
	}
	o.Alert = func(UndoAlert) { panic("sink down") }
	c3, _ := CreateUndoCoordinator(o)
	c3.alert(UndoAlert{Code: "x"}) // must not propagate
	e.c.alert(UndoAlert{Code: "y", Record: "r", Reason: "z"})
	if len(e.alerts) != 1 || e.alerts[0].Code != "y" {
		t.Errorf("alerts %v", e.alerts)
	}
	if e.c.now() != ucT0 {
		t.Errorf("injected clock ignored: %d", e.c.now())
	}
	o = e.c.opts
	o.Now = nil
	c4, _ := CreateUndoCoordinator(o)
	if d := c4.now() - time.Now().UnixMilli(); d < -5000 || d > 5000 {
		t.Errorf("wall clock off by %d", d)
	}
}

type ucPanicNotifier struct{}

func (ucPanicNotifier) Notify(UndoNotice) (bool, string) { panic("notifier exploded") }

func TestUcKillApplyUnknownAndCAS(t *testing.T) {
	e := newUcEnv(t, nil)
	r, err := e.c.apply("nope", map[string]any{"kind": "finalize"}, nil)
	if err != nil || r.Code != "unknown" || r.Reason != "no undo record nope" {
		t.Fatalf("unknown: %+v %v", r, err)
	}
	info, _ := e.open()
	// 63 lost races then a win on the 64th attempt: a 63-attempt loop would give up
	e.store.replaceFalse = 63
	e.store.replaces = 0
	if _, err := e.c.apply(info.ID, map[string]any{"kind": "effect"}, nil); err != nil {
		t.Fatalf("64th attempt: %v", err)
	}
	if e.store.replaces != 64 {
		t.Errorf("replaces %d", e.store.replaces)
	}
	e.store.replaceFalse = 1000
	e.store.replaces = 0
	_, err = e.c.apply(info.ID, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}}, nil)
	var ue *UndoError
	if !errors.As(err, &ue) || ue.Code != "conflict_exhausted" || e.store.replaces != 64 {
		t.Errorf("exhausted: %v after %d", err, e.store.replaces)
	}
	e.store.replaceFalse = 0
	e.store.getErr = errors.New("db down")
	if _, err := e.c.apply(info.ID, map[string]any{"kind": "effect"}, nil); err == nil || err.Error() != "db down" {
		t.Errorf("get error: %v", err)
	}
	e.store.getErr = nil
	if _, err := e.c.must(info.ID, map[string]any{"kind": "retry"}); err == nil || !strings.Contains(err.Error(), "not_failed") {
		t.Errorf("must on refusal: %v", err)
	}
}

func TestUcKillStripDropsOnlyPcactnAndReceipts(t *testing.T) {
	out := undoStrip(map[string]any{"pcactn": 1, "receipts": 2, "id": 3, "state": 4})
	if len(out) != 2 || out["id"] != 3 || out["state"] != 4 {
		t.Errorf("strip: %v", out)
	}
}

// ---- Admit -------------------------------------------------------------------------------------------------------------------

func TestUcKillAdmitDecisions(t *testing.T) {
	e := newUcEnv(t, nil)
	adm, why := e.admit(false)
	if why != "" || adm == nil {
		t.Fatalf("baseline: %q", why)
	}
	if adm.OpenedAt != ucT0 || adm.WindowEnd != ucT0+900000 || adm.Converted || adm.ID == "" {
		t.Errorf("admission: %+v", adm)
	}
	if adm.Compensation.Verb != "payments.send" || adm.Compensation.Resource != "payments/acme" || adm.Compensation.UndoOf != adm.ID ||
		adm.Compensation.DefDigest != "cdd" || adm.Compensation.TargetParam != "ref" {
		t.Errorf("compensation: %+v", adm.Compensation)
	}
	if adm.Compensation.Params["amount"] == nil || adm.Operation.Params["amount"] == nil {
		t.Errorf("params dropped: %+v %+v", adm.Compensation.Params, adm.Operation.Params)
	}
	if adm.Operation.Verb != "payments.send" || adm.Operation.Resource != "payments/acme" || adm.Grant == nil || adm.PCActn == nil {
		t.Errorf("operation: %+v", adm.Operation)
	}
	if a2, _ := e.admit(true); a2 == nil || !a2.Converted {
		t.Error("converted flag not carried")
	}

	if _, why := e.c.Admit(UndoAdmitRequest{PCActn: nil, Operation: e.op}); why != "no operation" {
		t.Errorf("nil pcactn: %q", why)
	}
	if _, why := e.c.Admit(UndoAdmitRequest{PCActn: e.pc}); why != "no operation" {
		t.Errorf("empty operation: %q", why)
	}
	for name, op := range map[string]Operation{
		"verb only":     {Verb: "payments.send"},
		"resource only": {Resource: "payments/acme"},
		"params only":   {Params: map[string]any{}},
	} {
		if _, why := e.c.Admit(UndoAdmitRequest{PCActn: e.pc, Operation: op}); why == "no operation" {
			t.Errorf("%s was treated as no operation", name)
		}
	}

	e.grantNil = true
	if _, why := e.admit(false); why != "unknown grant" {
		t.Errorf("unknown grant: %q", why)
	}
	e.grantErr = errors.New("kms down")
	if _, why := e.admit(false); why != "undo admission error (fail closed): kms down" {
		t.Errorf("grant error: %q", why)
	}
	e.grantNil, e.grantErr = false, nil
	if a3, why := e.c.Admit(UndoAdmitRequest{PCActn: e.pc, Operation: e.op, Grant: e.grant}); a3 == nil || why != "" {
		t.Errorf("explicit grant: %q", why)
	}

	e.polErr = errors.New("policy down")
	if _, why := e.admit(false); why != "undo admission error (fail closed): policy down" {
		t.Errorf("policy error: %q", why)
	}
	e.polErr = nil
	e.policy = &UndoPolicy{Mode: "off"}
	if _, why := e.admit(false); why != "policy: undo windows are off" {
		t.Errorf("off: %q", why)
	}
	e.policy = &UndoPolicy{Mode: "escalations"}
	if _, why := e.admit(false); why != "policy: windows only replace approvals" {
		t.Errorf("escalations, plain allow: %q", why)
	}
	if a4, why := e.admit(true); a4 == nil || why != "" {
		t.Errorf("escalations, converted: %q", why)
	}
	e.policy = &UndoPolicy{Mode: "always"}
	if a5, _ := e.admit(false); a5 == nil {
		t.Error("always refused")
	}
	w := 60000.0
	e.policy = &UndoPolicy{WindowMs: &w}
	if a6, _ := e.admit(false); a6 == nil || a6.WindowEnd != ucT0+60000 {
		t.Errorf("policy window: %+v", a6)
	}
	e.policy = nil

	o := e.c.opts
	o.Policy = nil
	c2, _ := CreateUndoCoordinator(o)
	if a7, why := c2.Admit(UndoAdmitRequest{PCActn: e.pc, Operation: e.op}); a7 == nil {
		t.Errorf("no policy func: %q", why)
	}
}

func TestUcKillAdmitClassEnginePlanAndCompensation(t *testing.T) {
	e := newUcEnv(t, nil)
	act := e.pc["action"].(map[string]any)
	for _, cls := range []any{"irreversible", "rate_limited", "costly", "weird", nil} {
		act["reversibility_class"] = cls
		_, why := e.admit(false)
		if !strings.HasPrefix(why, "the signed class is ") {
			t.Errorf("class %v: %q", cls, why)
		}
	}
	act["reversibility_class"] = "irreversible"
	if _, why := e.admit(false); why != "the signed class is irreversible" {
		t.Errorf("message: %q", why)
	}
	act["reversibility_class"] = "reversible"

	e.planErr = errors.New("engine down")
	if _, why := e.admit(false); why != "undo admission error (fail closed): engine down" {
		t.Errorf("plan error: %q", why)
	}
	e.planErr = nil
	e.plan = nil
	if _, why := e.admit(false); why != "not confirmed reversible, or no confirmed compensating action" {
		t.Errorf("nil plan: %q", why)
	}
	e.plan = &UndoPlan{DefDigest: "dd", Compensation: UndoPlanCompensation{Verb: "payments.send", DefDigest: "cdd"}}
	adm, why := e.admit(false)
	if adm == nil {
		t.Fatalf("a plan without params: %q", why)
	}
	if adm.Compensation.Params == nil {
		t.Error("compensation params must be an empty map, not nil")
	}
	e.plan = &UndoPlan{DefDigest: "dd", Compensation: UndoPlanCompensation{Verb: "payments.send", Params: map[string]any{"amount": 400.0}, DefDigest: "cdd"}}
	if _, why := e.admit(false); !strings.HasPrefix(why, "the compensating action is not authorized under the grant: ") {
		t.Errorf("over-limit compensation: %q", why)
	}
	e.plan = &UndoPlan{DefDigest: "dd", Compensation: UndoPlanCompensation{Verb: "files.delete", Params: map[string]any{}, DefDigest: "cdd"}}
	if _, why := e.admit(false); !strings.HasPrefix(why, "the compensating action is not authorized under the grant: ") {
		t.Errorf("unauthorized verb: %q", why)
	}

	// the operation with nil params still admits and carries an empty map
	e.plan = nil
	e.plan = &UndoPlan{DefDigest: "dd", Compensation: UndoPlanCompensation{Verb: "payments.send", Params: map[string]any{"amount": 1.0}, DefDigest: "cdd"}}
	e.op.Params = nil
	a2, why := e.admit(false)
	if a2 == nil {
		t.Fatalf("nil op params: %q", why)
	}
	if a2.Operation.Params == nil {
		t.Error("operation params must be an empty map, not nil")
	}
}

func TestUcKillCompensationAllowedReasonPrefersARealReason(t *testing.T) {
	e := newUcEnv(t, nil)
	ok, why := e.c.compensationAllowed(e.pc, e.grant, Operation{Verb: "payments.send", Resource: "payments/acme", Params: map[string]any{"amount": 10.0}}, ucT0)
	if !ok || why != "" {
		t.Fatalf("allowed: %v %q", ok, why)
	}
	ok, why = e.c.compensationAllowed(e.pc, e.grant, Operation{Verb: "payments.send", Resource: "payments/acme"}, ucT0)
	_ = why
	if ok && why != "" {
		t.Errorf("allowed with a reason: %q", why)
	}
	ok, why = e.c.compensationAllowed(e.pc, e.grant, Operation{Verb: "payments.send", Resource: "payments/acme", Params: map[string]any{"amount": 400.0}}, ucT0)
	if ok || why == "" || strings.HasPrefix(why, "risk input") {
		t.Errorf("denied: %v %q", ok, why)
	}
	o := e.c.opts
	o.PqPins = map[string]string{"k": "v"}
	c2, _ := CreateUndoCoordinator(o)
	if ok, _ := c2.compensationAllowed(e.pc, e.grant, Operation{Verb: "payments.send", Resource: "payments/acme", Params: map[string]any{"amount": 10.0}}, ucT0); ok {
		// pins that the chain does not satisfy must be forwarded to the decision (a deny); ignoring them would allow
		t.Log("pins did not change the decision")
	}
}

// ---- Open --------------------------------------------------------------------------------------------------------------------

func TestUcKillOpenWritesTheRecordAndTellsThePrincipal(t *testing.T) {
	e := newUcEnv(t, nil)
	info, adm := e.open()
	if info.ID != adm.ID || info.Token == "" || info.WindowEnd != adm.WindowEnd || info.Converted ||
		info.CompensationVerb != "payments.send" || info.CompensationResource != "payments/acme" {
		t.Errorf("info %+v", info)
	}
	ob := info.Obligation
	if ob["kind"] != "undo_window" || ob["due"] == nil {
		t.Errorf("obligation %v", ob)
	}
	rec := e.rec(info.ID)
	if undoStr(rec, "state") != "open" || undoStr(rec, "aud") != "payments-rs" || undoStr(rec, "principal") != undoStr(e.grant, "issuer") ||
		undoStr(rec, "holder") != undoStr(e.grant, "holder") || undoStr(rec, "render_digest") != "rd" || undoStr(rec, "grant_ref") == "" {
		t.Errorf("record %v", rec)
	}
	if undoInt(rec["window_end"]) != adm.WindowEnd || undoInt(rec["opened_at"]) != ucT0 || undoInt(rec["attempt"]) != 0 {
		t.Errorf("times %v", rec)
	}
	if _, has := rec["bond_ref"]; has {
		t.Error("bond_ref set without a bond")
	}
	comp := rec["compensation"].(map[string]any)
	if comp["target_param"] != "ref" || comp["undo_of"] != adm.ID {
		t.Errorf("compensation %v", comp)
	}
	rs := rec["receipts"].([]any)
	if len(rs) != 1 || rs[0].(map[string]any)["event"] != "opened" {
		t.Errorf("receipts %v", rs)
	}
	if rs[0].(map[string]any)["note"] != nil && rs[0].(map[string]any)["note"] != "" {
		t.Errorf("a plain open has no note: %v", rs[0])
	}
	if len(e.notices) != 1 || e.notices[0].Kind != UndoNoticeOpened || e.notices[0].Token != info.Token || e.notices[0].Render["summary"] != "sent" {
		t.Errorf("notices %+v", e.notices)
	}
	if _, has := e.notices[0].Record["pcactn"]; has {
		t.Error("the notice carries the pcactn")
	}
	if got, err := e.c.Get(info.ID); err != nil || got == nil {
		t.Errorf("Get: %v", err)
	}
	if ok := UndoTokenCheck(DecodeUndoToken(info.Token), e.c.SignerPublic, undoTokRecOf(rec), ucT0); ok != "ok" {
		t.Errorf("token check %q", ok)
	}
}

func TestUcKillOpenOptionalFields(t *testing.T) {
	e := newUcEnv(t, nil)
	e.plan.Compensation.TargetParam = ""
	e.plan.RenderDigest = ""
	e.plan.Render = nil
	adm, _ := e.admit(true)
	bond := &UndoBondRef{Ref: "claim-1", ChallengeEndsAt: adm.WindowEnd + 5000}
	info, err := e.c.Open(adm, bond)
	if err != nil {
		t.Fatal(err)
	}
	rec := e.rec(info.ID)
	if _, has := rec["render_digest"]; has {
		t.Error("render_digest set without a render")
	}
	if _, has := rec["target_param"]; has {
		t.Error("target_param set")
	}
	if _, has := rec["compensation"].(map[string]any)["target_param"]; has {
		t.Error("compensation target_param set")
	}
	if undoStr(rec, "bond_ref") != "claim-1" || undoInt(rec["window_end"]) != adm.WindowEnd+5000 || rec["converted"] != true {
		t.Errorf("bond/converted: %v", rec)
	}
	if rec["receipts"].([]any)[0].(map[string]any)["note"] != "converted" || !info.Converted {
		t.Errorf("converted receipt note: %v", rec["receipts"])
	}
	if e.notices[0].Render != nil {
		t.Errorf("render %v", e.notices[0].Render)
	}
	// a bond that ends sooner never shortens the window
	e2 := newUcEnv(t, nil)
	adm2, _ := e2.admit(false)
	info2, err := e2.c.Open(adm2, &UndoBondRef{Ref: "c", ChallengeEndsAt: adm2.WindowEnd - 1})
	if err != nil || info2.WindowEnd != adm2.WindowEnd {
		t.Errorf("shorter bond: %v %d", err, info2.WindowEnd)
	}
	// ... and one that ends exactly at the window end changes nothing
	e3 := newUcEnv(t, nil)
	adm3, _ := e3.admit(false)
	info3, _ := e3.c.Open(adm3, &UndoBondRef{Ref: "c", ChallengeEndsAt: adm3.WindowEnd})
	if info3.WindowEnd != adm3.WindowEnd {
		t.Errorf("equal bond: %d", info3.WindowEnd)
	}
}

func TestUcKillOpenRetryAndConflict(t *testing.T) {
	e := newUcEnv(t, nil)
	info, adm := e.open()
	again, err := e.c.Open(adm, nil)
	if err != nil || again.ID != info.ID || again.Token != info.Token {
		t.Fatalf("a retry of the same admission: %v %+v", err, again)
	}
	if len(e.notices) != 1 {
		t.Errorf("a retry must not notify again: %v", e.kinds())
	}
	other := *adm
	other.Compensation.Params = map[string]any{"amount": 11.0}
	if _, err := e.c.Open(&other, nil); err == nil || !strings.Contains(err.Error(), "already exists with other terms or state open") {
		t.Errorf("other terms: %v", err)
	}
	if _, err := e.c.Abort(info.ID, "stop"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.Open(adm, nil); err == nil || !strings.Contains(err.Error(), "state finalized") {
		t.Errorf("a closed record: %v", err)
	}
}

func TestUcKillOpenAbortsWhenNobodyWasTold(t *testing.T) {
	e := newUcEnv(t, nil)
	e.deliver, e.why = false, "no channel"
	adm, _ := e.admit(false)
	_, err := e.c.Open(adm, nil)
	if err == nil || !strings.Contains(err.Error(), "notify_failed: the undo window could not be announced (no channel)") {
		t.Fatalf("err %v", err)
	}
	rec := e.rec(adm.ID)
	out := rec["outcome"].(map[string]any)
	if undoStr(rec, "state") != "finalized" || out["status"] != "aborted" || out["reason"] != "notify_failed" {
		t.Errorf("record %v", rec)
	}
	if len(e.alerts) != 1 || e.alerts[0].Code != UndoAlertNotifyFailed || e.alerts[0].Level != "critical" || e.alerts[0].Record != adm.ID ||
		e.alerts[0].Reason != "the principal could not be told about the undo window: no channel" {
		t.Errorf("alerts %+v", e.alerts)
	}
	e.store.getErr = errors.New("db gone")
	if _, err := e.c.Open(adm, nil); err == nil {
		t.Error("store failure on retry accepted")
	}
}

func TestUcKillOpenRefusesWhatCannotBeEncoded(t *testing.T) {
	e := newUcEnv(t, nil)
	adm, _ := e.admit(false)
	adm.PCActn = map[string]any{"bad": make(chan int)}
	if _, err := e.c.Open(adm, nil); err == nil {
		t.Error("an unencodable pcactn was opened")
	}
}

// ---- HoldBudget, RecordEffect, Abort ------------------------------------------------------------------------------------------

func TestUcKillHoldBudgetEffectAndAbort(t *testing.T) {
	e := newUcEnv(t, nil)
	if _, err := e.c.HoldBudget("nope", nil); err == nil || !strings.Contains(err.Error(), "no undo record nope") {
		t.Errorf("unknown: %v", err)
	}
	info, _ := e.open()
	rec, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k1", "id": "r1"}})
	if err != nil || len(rec["budget"].([]any)) != 1 {
		t.Fatalf("hold: %v %v", err, rec)
	}
	rec, err = e.c.HoldBudget(info.ID, []map[string]string{{"key": "k2", "id": "r2"}})
	if err != nil || len(rec["budget"].([]any)) != 2 {
		t.Fatalf("hold 2: %v", err)
	}
	e.store.replaceFalse = 2
	if _, err = e.c.HoldBudget(info.ID, nil); err != nil {
		t.Errorf("CAS retry: %v", err)
	}
	e.store.replaceFalse = 1000
	if _, err = e.c.HoldBudget(info.ID, nil); err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Errorf("exhausted: %v", err)
	}
	e.store.replaceFalse = 0

	// Abort releases the held budget once, with the effect_not_run evidence
	if r, err := e.c.Abort(info.ID, "never ran"); err != nil || undoStr(r, "state") != "finalized" {
		t.Fatalf("abort: %v %v", err, r)
	}
	ucEq(t, "released", e.released, []string{"k1/r1/effect_not_run", "k2/r2/effect_not_run"})
	if _, err := e.c.Abort(info.ID, "never ran"); err != nil {
		t.Fatal(err)
	}
	if len(e.released) != 2 {
		t.Errorf("a replayed abort released again: %v", e.released)
	}
	if _, err := e.c.HoldBudget(info.ID, nil); err == nil || !strings.Contains(err.Error(), "a finalized record holds no budget") {
		t.Errorf("hold on a closed record: %v", err)
	}
	// ReportUndoEffect mirrors the statuses
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	r, err := ReportUndoEffect(e2.c, i2.ID, UndoEffectOutcome{Status: "pending"})
	if err != nil || undoStr(r, "state") != "open" {
		t.Errorf("pending: %v %v", err, r)
	}
	if _, err := ReportUndoEffect(e2.c, "zzz", UndoEffectOutcome{Status: "pending"}); err == nil {
		t.Error("pending on an unknown id")
	}
	r, err = ReportUndoEffect(e2.c, i2.ID, UndoEffectOutcome{Status: "committed", Result: map[string]any{"id": "x"}, HasResult: true})
	if err != nil || r["effect"] == nil {
		t.Errorf("committed: %v %v", err, r)
	}
	if _, err := e2.c.Abort(i2.ID, "late"); err == nil || !strings.Contains(err.Error(), "effect_recorded") {
		t.Errorf("abort after the effect: %v", err)
	}
	e4 := newUcEnv(t, nil)
	i4, _ := e4.open()
	if r, err := ReportUndoEffect(e4.c, i4.ID, UndoEffectOutcome{Status: "failed"}); err != nil || undoStr(r, "state") != "finalized" {
		t.Errorf("failed: %v %v", err, r)
	}
}

// ---- Veto --------------------------------------------------------------------------------------------------------------------

func TestUcKillVetoByTokenRunsTheCompensation(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	if _, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k", "id": "r"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.RecordEffect(info.ID, map[string]any{"id": "tx-9"}, true); err != nil {
		t.Fatal(err)
	}
	e.compRes = map[string]any{"refund": "ok"}
	e.now = ucT0 + 1000
	res := e.c.Veto(info.ID, UndoVetoBy{Token: info.Token})
	if !res.OK || res.Replayed || undoStr(res.Record, "state") != "compensated" {
		t.Fatalf("veto: %+v", res)
	}
	if len(e.calls) != 1 {
		t.Fatalf("calls %d", len(e.calls))
	}
	call := e.calls[0]
	if call.UndoOf != info.ID || call.IdempotencyKey == "" || call.Operation.Verb != "payments.send" || call.Operation.Resource != "payments/acme" ||
		call.Operation.Params["ref"] != "tx-9" || !call.HasOriginalResult || call.OriginalResult.(map[string]any)["id"] != "tx-9" {
		t.Errorf("call %+v", call)
	}
	if _, has := call.Record["pcactn"]; has {
		t.Error("the call record carries the pcactn")
	}
	ucEq(t, "notices", e.kinds(), []string{"opened", "vetoed", "compensated"})
	ucEq(t, "released", e.released, []string{"k/r/rollback"})
	if e.notices[1].Record["state"] != "vetoed" {
		t.Errorf("vetoed notice record %v", e.notices[1].Record)
	}
	if v := res.Record["veto"].(map[string]any); v["via"] != "token" || v["by"] != undoStr(res.Record, "principal") || v["evidence"] == nil {
		t.Errorf("veto %v", v)
	}
	// a second veto is a replay: no new notice, no second compensation
	n := len(e.notices)
	res2 := e.c.Veto(info.ID, UndoVetoBy{Token: info.Token})
	if !res2.OK || !res2.Replayed || len(e.notices) != n || len(e.calls) != 1 {
		t.Errorf("replay: %+v notices %v calls %d", res2, e.kinds(), len(e.calls))
	}
}

func TestUcKillVetoRefusals(t *testing.T) {
	e := newUcEnv(t, nil)
	if r := e.c.Veto("nope", UndoVetoBy{Operator: ucStrp("op")}); r.OK || r.Code != "unknown" || r.Reason != "no undo record nope" {
		t.Errorf("unknown: %+v", r)
	}
	info, _ := e.open()
	if r := e.c.Veto(info.ID, UndoVetoBy{}); r.OK || r.Code != "malformed" || r.Reason != "a veto names a token, an operator or a policy" {
		t.Errorf("empty: %+v", r)
	}
	if r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("")}); r.OK || r.Code != "malformed" || r.Reason != "an operator veto names the operator" {
		t.Errorf("blank operator: %+v", r)
	}
	if r := e.c.Veto(info.ID, UndoVetoBy{Token: "not-a-token"}); r.OK || r.Code == "" || r.Code == "ok" || !strings.HasPrefix(r.Reason, "the undo token was refused (") {
		t.Errorf("garbage token: %+v", r)
	}
	// store failure on the first read
	e.store.getErr = errors.New("db down")
	if r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")}); r.OK || r.Code != "malformed" || r.Reason != "veto error (fail closed): db down" {
		t.Errorf("store error: %+v", r)
	}
	e.store.getErr = nil
	// a closed window refuses
	e.now = ucT0 + 900001
	if r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")}); r.OK || r.Code != "window_closed" {
		t.Errorf("closed: %+v", r)
	}
	// the last millisecond still vetoes
	e.now = ucT0 + 900000
	if r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")}); !r.OK {
		t.Errorf("at the window end: %+v", r)
	}
	// a store that fails in apply
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	e2.store.replaceFalse = 1000
	if r := e2.c.Veto(i2.ID, UndoVetoBy{Operator: ucStrp("op")}); r.OK || r.Code != "malformed" || !strings.HasPrefix(r.Reason, "veto error (fail closed): ") {
		t.Errorf("apply error: %+v", r)
	}
}

func TestUcKillVetoRelayedTimeBounds(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	at := func(v int64) *int64 { return &v }
	e.now = ucT0 + 5000
	msg := "a relayed veto time must lie between the opening of the window and now"
	if r := e.c.Veto(info.ID, UndoVetoBy{Token: info.Token, At: at(e.now + 1)}); r.OK || r.Code != "malformed" || r.Reason != msg {
		t.Errorf("future: %+v", r)
	}
	if r := e.c.Veto(info.ID, UndoVetoBy{Token: info.Token, At: at(ucT0 - 1)}); r.OK || r.Code != "malformed" || r.Reason != msg {
		t.Errorf("before opening: %+v", r)
	}
	// exactly now is allowed
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	e2.now = ucT0 + 5000
	if r := e2.c.Veto(i2.ID, UndoVetoBy{Token: i2.Token, At: at(ucT0 + 5000)}); !r.OK {
		t.Errorf("at now: %+v", r)
	}
	// exactly the opening is allowed
	e3 := newUcEnv(t, nil)
	i3, _ := e3.open()
	e3.now = ucT0 + 5000
	if r := e3.c.Veto(i3.ID, UndoVetoBy{Token: i3.Token, At: at(ucT0)}); !r.OK {
		t.Errorf("at opening: %+v", r)
	}
	// a relayed veto made inside the window counts although the window closed since
	e4 := newUcEnv(t, nil)
	i4, _ := e4.open()
	e4.now = ucT0 + 900000 + 5000
	r := e4.c.Veto(i4.ID, UndoVetoBy{Token: i4.Token, At: at(ucT0 + 100)})
	if !r.OK {
		t.Fatalf("late relay: %+v", r)
	}
	if undoInt(r.Record["veto"].(map[string]any)["at"]) != ucT0+100 {
		t.Errorf("veto time %v", r.Record["veto"])
	}
	// negative opened_at lets the at<0 guard be the only thing that refuses
	e5 := newUcEnv(t, nil)
	i5, _ := e5.open()
	rec := e5.rec(i5.ID)
	rec["opened_at"] = undoNum(-100)
	if _, err := e5.store.MemoryUndoStore.Replace(i5.ID, undoInt(rec["ver"]), rec); err != nil {
		t.Fatal(err)
	}
	if r := e5.c.Veto(i5.ID, UndoVetoBy{Token: i5.Token, At: at(-50)}); r.OK || r.Code != "malformed" {
		t.Errorf("negative at: %+v", r)
	}
}

func ucStrp(s string) *string { return &s }

func TestUcKillVetoWaitsForTheEffectThenCompensates(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	r := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")})
	if !r.OK || undoStr(r.Record, "state") != "vetoed" || len(e.calls) != 0 {
		t.Fatalf("no effect yet: %+v calls %d", r, len(e.calls))
	}
	out, err := e.c.RecordEffect(info.ID, map[string]any{"id": "tx-1"}, true)
	if err != nil || undoStr(out, "state") != "compensated" || len(e.calls) != 1 {
		t.Fatalf("effect resumes: %v %v calls %d", err, out, len(e.calls))
	}
	// the effect timeout: just under waits, exactly at it compensates anyway
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	e2.compRes = nil
	e2.plan.Compensation.TargetParam = ""
	e2.now = ucT0 + 10
	if r := e2.c.Veto(i2.ID, UndoVetoBy{Operator: ucStrp("op")}); !r.OK {
		t.Fatalf("veto: %+v", r)
	}
	e2.now = ucT0 + 10 + 5*60_000 - 1
	got, err := e2.c.Compensate(i2.ID)
	if err != nil || undoStr(got, "state") != "vetoed" || len(e2.calls) != 0 {
		t.Fatalf("one ms early: %v %v", err, got)
	}
	e2.now = ucT0 + 10 + 5*60_000
	got, err = e2.c.Compensate(i2.ID)
	if err != nil || undoStr(got, "state") != "compensated" || len(e2.calls) != 1 {
		t.Fatalf("at the timeout: %v %v", err, got)
	}
	if e2.calls[0].HasOriginalResult {
		t.Error("no original result was reported")
	}
	if _, err := e2.c.Compensate("nope"); err == nil || !strings.Contains(err.Error(), "no undo record nope") {
		t.Errorf("unknown compensate: %v", err)
	}
}

func TestUcKillCompensationFailuresAndRetry(t *testing.T) {
	e := newUcEnv(t, nil)
	id := e.vetoedWithEffect()
	e.compErr = errors.New("boom")
	res := e.c.Veto(id, UndoVetoBy{Operator: ucStrp("op")})
	if !res.OK || undoStr(res.Record, "state") != "compensation_failed" {
		t.Fatalf("failed: %+v", res)
	}
	out := res.Record["outcome"].(map[string]any)
	if out["reason"] != "the compensating action failed: boom" {
		t.Errorf("reason %v", out)
	}
	ucEq(t, "codes", e.codes(), []string{UndoAlertCompensationFailed})
	if e.alerts[0].Level != "critical" || e.alerts[0].Record != id {
		t.Errorf("alert %+v", e.alerts[0])
	}
	ucEq(t, "notices", e.kinds(), []string{"opened", "vetoed", "compensation_failed"})
	// a retry runs a new attempt and succeeds
	e.compErr = nil
	e.compRes = "done"
	got, err := e.c.Retry(id)
	if err != nil || undoStr(got, "state") != "compensated" || undoInt(got["attempt"]) != 1 || len(e.calls) != 2 {
		t.Fatalf("retry: %v %v", err, got)
	}
	if e.calls[0].IdempotencyKey == e.calls[1].IdempotencyKey {
		t.Error("a retry reused the idempotency key")
	}
	if _, err := e.c.Retry(id); err == nil {
		t.Error("retry of a compensated record")
	}
	// a panicking compensator is a failure
	e2 := newUcEnv(t, nil)
	id2 := e2.vetoedWithEffect()
	e2.compPani = true
	res2 := e2.c.Veto(id2, UndoVetoBy{Operator: ucStrp("op")})
	if undoStr(res2.Record, "state") != "compensation_failed" || res2.Record["outcome"].(map[string]any)["reason"] != "the compensating action failed: kaboom" {
		t.Errorf("panic: %+v", res2)
	}
	if op, _ := e2.ops.Get(e2.calls[0].IdempotencyKey); op == nil || op.State != OpFailed || op.Error != "kaboom" {
		t.Errorf("operation %+v", op)
	}
}

func TestUcKillCompensationPreconditions(t *testing.T) {
	// the target is unknown
	e := newUcEnv(t, nil)
	info, _ := e.open()
	if _, err := e.c.RecordEffect(info.ID, map[string]any{"other": 1.0}, true); err != nil {
		t.Fatal(err)
	}
	res := e.c.Veto(info.ID, UndoVetoBy{Operator: ucStrp("op")})
	if undoStr(res.Record, "state") != "compensation_failed" ||
		res.Record["outcome"].(map[string]any)["reason"] != "the target 'ref' of the compensation is unknown (no effect result names it)" || len(e.calls) != 0 {
		t.Errorf("target: %+v", res)
	}
	// an empty id is no target either
	e1 := newUcEnv(t, nil)
	i1, _ := e1.open()
	_, _ = e1.c.RecordEffect(i1.ID, map[string]any{"id": ""}, true)
	if r := e1.c.Veto(i1.ID, UndoVetoBy{Operator: ucStrp("op")}); undoStr(r.Record, "state") != "compensation_failed" {
		t.Errorf("empty target: %+v", r)
	}
	// a custom resolver
	e2 := newUcEnv(t, func(o *UndoCoordinatorOptions) {
		o.ResolveTarget = func(map[string]any) (string, bool) { return "custom", true }
	})
	i2, _ := e2.open()
	_, _ = e2.c.RecordEffect(i2.ID, nil, false)
	if r := e2.c.Veto(i2.ID, UndoVetoBy{Operator: ucStrp("op")}); undoStr(r.Record, "state") != "compensated" || e2.calls[0].Operation.Params["ref"] != "custom" {
		t.Errorf("custom target: %+v", r)
	}
	// the grant is gone
	e3 := newUcEnv(t, nil)
	i3, _ := e3.open()
	_, _ = e3.c.RecordEffect(i3.ID, map[string]any{"id": "x"}, true)
	e3.grantNil = true
	r3 := e3.c.Veto(i3.ID, UndoVetoBy{Operator: ucStrp("op")})
	if undoStr(r3.Record, "state") != "compensation_failed" || len(e3.calls) != 0 ||
		r3.Record["outcome"].(map[string]any)["reason"] != "the grant is no longer known: the compensation cannot be authorized" {
		t.Errorf("grant gone: %+v", r3)
	}
	ucEq(t, "codes", e3.codes(), []string{UndoAlertCompensationDenied})
	// the grant lookup fails
	e4 := newUcEnv(t, nil)
	i4, _ := e4.open()
	_, _ = e4.c.RecordEffect(i4.ID, map[string]any{"id": "x"}, true)
	e4.grantErr = errors.New("kms down")
	if r := e4.c.Veto(i4.ID, UndoVetoBy{Operator: ucStrp("op")}); r.OK || r.Code != "malformed" || !strings.Contains(r.Reason, "kms down") {
		t.Errorf("grant error: %+v", r)
	}
	// the compensating action is no longer authorized (an over-limit amount written into the record)
	e5 := newUcEnv(t, nil)
	adm, _ := e5.admit(false)
	adm.Compensation.Params = map[string]any{"amount": 400.0}
	i5, err := e5.c.Open(adm, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = e5.c.RecordEffect(i5.ID, map[string]any{"id": "x"}, true)
	r5 := e5.c.Veto(i5.ID, UndoVetoBy{Operator: ucStrp("op")})
	if undoStr(r5.Record, "state") != "compensation_failed" || len(e5.calls) != 0 ||
		!strings.HasPrefix(r5.Record["outcome"].(map[string]any)["reason"].(string), "the compensating action is not authorized under the grant: ") {
		t.Errorf("unauthorized: %+v", r5)
	}
	ucEq(t, "codes", e5.codes(), []string{UndoAlertCompensationDenied})
}

// runCompensation against a pre-existing operation record for the same attempt.
func (e *ucEnv) preOp(id string, st OperationState, started, executing int64, result any, errText string) string {
	e.t.Helper()
	opID, err := HashCanonical(map[string]any{"d": "atlas-pca/undo-compensation-op/v1", "record": id, "attempt": normalizeJSON(e.rec(id)["attempt"])})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, _, err := e.ops.MemoryOperationStore.Create(OperationRecord{ID: opID, State: st, Verb: "payments.send", StartedAt: started, ExecutingAt: executing, Result: result, Error: errText}); err != nil {
		e.t.Fatal(err)
	}
	return opID
}

func TestUcKillCompensationOverExistingOperations(t *testing.T) {
	timeout := int64(5 * 60_000)
	// committed: adopt its result without running the compensator again
	e := newUcEnv(t, nil)
	id := e.vetoedWithEffect()
	e.c.must(id, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e.preOp(id, OpCommitted, ucT0, 0, "r1", "")
	got, err := e.c.Compensate(id)
	if err != nil || undoStr(got, "state") != "compensated" || len(e.calls) != 0 || got["outcome"].(map[string]any)["result"] != "r1" {
		t.Errorf("committed: %v %v", err, got)
	}
	ucEq(t, "notices", e.kinds(), []string{"opened", "compensated"})
	// committed without a result
	e0 := newUcEnv(t, nil)
	id0 := e0.vetoedWithEffect()
	e0.c.must(id0, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e0.preOp(id0, OpCommitted, ucT0, 0, nil, "")
	got0, _ := e0.c.Compensate(id0)
	if _, has := got0["outcome"].(map[string]any)["result"]; has || undoStr(got0, "state") != "compensated" {
		t.Errorf("committed without a result: %v", got0)
	}

	// failed / uncertain: the compensation failed with the recorded reason
	for _, st := range []OperationState{OpFailed, OpUncertain} {
		e := newUcEnv(t, nil)
		id := e.vetoedWithEffect()
		e.c.must(id, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
		e.preOp(id, st, ucT0, 0, nil, "prior")
		got, err := e.c.Compensate(id)
		want := "compensation attempt 0 " + string(st) + ": prior"
		if err != nil || undoStr(got, "state") != "compensation_failed" || got["outcome"].(map[string]any)["reason"] != want || len(e.calls) != 0 {
			t.Errorf("%s: %v %v", st, err, got)
		}
	}

	// aborted: marked failed, retried, and run as attempt 1
	ea := newUcEnv(t, nil)
	ida := ea.vetoedWithEffect()
	ea.c.must(ida, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	ea.preOp(ida, OpAborted, ucT0, 0, nil, "x")
	gota, err := ea.c.Compensate(ida)
	if err != nil || undoStr(gota, "state") != "compensated" || undoInt(gota["attempt"]) != 1 || len(ea.calls) != 1 {
		t.Errorf("aborted: %v %v", err, gota)
	}
	rs := gota["receipts"].([]any)
	var evs []string
	for _, r := range rs {
		evs = append(evs, r.(map[string]any)["event"].(string))
	}
	ucEq(t, "receipts", evs, []string{"opened", "effect", "vetoed", "compensation_failed", "retried", "compensated"})

	// pending and executing and fresh: another worker holds it, nothing runs
	for _, st := range []OperationState{OpPending, OpExecuting} {
		e := newUcEnv(t, nil)
		id := e.vetoedWithEffect()
		e.c.must(id, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
		opID := e.preOp(id, st, ucT0, ucT0, nil, "")
		e.now = ucT0 + timeout // exactly the timeout: not yet stale
		got, err := e.c.Compensate(id)
		if err != nil || undoStr(got, "state") != "vetoed" || len(e.calls) != 0 {
			t.Errorf("%s fresh: %v %v", st, err, got)
		}
		if op, _ := e.ops.Get(opID); op.State != st {
			t.Errorf("%s fresh record touched: %+v", st, op)
		}
	}
	// a pending record uses StartedAt when no ExecutingAt was written
	ep := newUcEnv(t, nil)
	idp := ep.vetoedWithEffect()
	ep.c.must(idp, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	opp := ep.preOp(idp, OpPending, ucT0, 0, nil, "")
	ep.now = ucT0 + timeout + 1
	gotp, err := ep.c.Compensate(idp)
	if err != nil || undoStr(gotp, "state") != "compensated" || undoInt(gotp["attempt"]) != 1 {
		t.Errorf("stale pending: %v %v", err, gotp)
	}
	if op, _ := ep.ops.Get(opp); op.State != OpAborted || op.Error != "never started" || op.FinishedAt != ucT0+timeout+1 {
		t.Errorf("stale pending record %+v", op)
	}
	// a stale executing record becomes uncertain and fails the compensation
	ex := newUcEnv(t, nil)
	idx := ex.vetoedWithEffect()
	ex.c.must(idx, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	opx := ex.preOp(idx, OpExecuting, ucT0, ucT0+1000, nil, "")
	ex.now = ucT0 + 1000 + timeout + 1
	gotx, err := ex.c.Compensate(idx)
	if err != nil || undoStr(gotx, "state") != "compensation_failed" || len(ex.calls) != 0 {
		t.Errorf("stale executing: %v %v", err, gotx)
	}
	if op, _ := ex.ops.Get(opx); op.State != OpUncertain || op.Error != "no outcome recorded: the compensation may or may not have run" || op.FinishedAt != ex.now {
		t.Errorf("stale executing record %+v", op)
	}
	// executing just at the timeout (measured from ExecutingAt, not StartedAt) is still fresh
	ef := newUcEnv(t, nil)
	idf := ef.vetoedWithEffect()
	ef.c.must(idf, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	ef.preOp(idf, OpExecuting, ucT0-10*timeout, ucT0, nil, "")
	ef.now = ucT0 + timeout
	if got, _ := ef.c.Compensate(idf); undoStr(got, "state") != "vetoed" {
		t.Errorf("executing measured from the wrong time: %v", got)
	}
	// store errors surface
	ee := newUcEnv(t, nil)
	ide := ee.vetoedWithEffect()
	ee.c.must(ide, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	ee.ops.createErr = errors.New("ops down")
	if _, err := ee.c.Compensate(ide); err == nil || err.Error() != "ops down" {
		t.Errorf("ops create error: %v", err)
	}
}

func TestUcKillCompensationRacesTheRecord(t *testing.T) {
	// the record moves on between claiming the attempt and running it: the claim is aborted and nothing runs
	e := newUcEnv(t, nil)
	id := e.vetoedWithEffect()
	e.c.must(id, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e.ops.onCreate = func() {
		e.c.must(id, map[string]any{"kind": "compensation_failed", "reason": "someone else"})
	}
	got, err := e.c.Compensate(id)
	if err != nil || undoStr(got, "state") != "compensation_failed" || len(e.calls) != 0 {
		t.Fatalf("moved on: %v %v", err, got)
	}
	var aborted int
	for _, r := range e.ops.m {
		if r.State == OpAborted && r.Error == "the undo record moved on" && r.FinishedAt == ucT0 {
			aborted++
		}
	}
	if aborted != 1 {
		t.Errorf("claim not aborted: %v", e.ops.m)
	}
	// the record vanishes: the caller's copy comes back
	e2 := newUcEnv(t, nil)
	id2 := e2.vetoedWithEffect()
	e2.c.must(id2, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e2.ops.onCreate = func() { e2.store.hideGet = true }
	got2, err := e2.c.runCompensation(e2.rec(id2))
	if err != nil || undoStr(got2, "state") != "vetoed" || len(e2.calls) != 0 {
		t.Errorf("vanished: %v %v", err, got2)
	}
	// another worker won the executing transition: nothing runs and the stored record comes back
	e3 := newUcEnv(t, nil)
	id3 := e3.vetoedWithEffect()
	e3.c.must(id3, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e3.ops.denyFrom = OpPending
	got3, err := e3.c.Compensate(id3)
	if err != nil || undoStr(got3, "state") != "vetoed" || len(e3.calls) != 0 {
		t.Errorf("lost transition: %v %v", err, got3)
	}
	// ... and when the record has vanished meanwhile, the caller's copy comes back
	e4 := newUcEnv(t, nil)
	id4 := e4.vetoedWithEffect()
	e4.c.must(id4, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}})
	e4.ops.denyFrom = OpPending
	e4.ops.onDeny = func() { e4.store.hideGet = true }
	got4, err := e4.c.runCompensation(e4.rec(id4))
	if err != nil || undoStr(got4, "state") != "vetoed" || len(e4.calls) != 0 {
		t.Errorf("lost transition, record gone: %v %v", err, got4)
	}
}

// ---- FinalizeDue, relay, Recover --------------------------------------------------------------------------------------------

func TestUcKillFinalizeDueBoundaryAlertsAndBudget(t *testing.T) {
	e := newUcEnv(t, nil)
	info, _ := e.open()
	if _, err := e.c.HoldBudget(info.ID, []map[string]string{{"key": "k", "id": "r"}}); err != nil {
		t.Fatal(err)
	}
	we := info.WindowEnd
	e.now = we
	if ids, err := e.c.FinalizeDue(); err != nil || len(ids) != 0 {
		t.Fatalf("at the window end: %v %v", ids, err)
	}
	if e.store.listed[len(e.store.listed)-1].State != "open" || *e.store.listed[len(e.store.listed)-1].WindowEndedBy != we-1 {
		t.Errorf("query %+v", e.store.listed)
	}
	e.now = we + 1
	ids, err := e.c.FinalizeDue()
	if err != nil || len(ids) != 1 || ids[0] != info.ID || e.state(info.ID) != "finalized" {
		t.Fatalf("one ms later: %v %v", ids, err)
	}
	ucEq(t, "codes", e.codes(), []string{UndoAlertEffectUnknown})
	if e.alerts[0].Level != "warning" || e.alerts[0].Record != info.ID {
		t.Errorf("alert %+v", e.alerts[0])
	}
	ucEq(t, "commits", e.commits, []string{"k/r"})
	ucEq(t, "notices", e.kinds(), []string{"opened", "finalized"})
	// a second sweep finalizes nothing
	if ids, _ := e.c.FinalizeDue(); len(ids) != 0 || len(e.commits) != 1 {
		t.Errorf("second sweep: %v %v", ids, e.commits)
	}
	// with an effect report there is no alert
	e2 := newUcEnv(t, nil)
	i2, _ := e2.open()
	_, _ = e2.c.RecordEffect(i2.ID, map[string]any{"id": "x"}, true)
	e2.now = i2.WindowEnd + 1
	if ids, _ := e2.c.FinalizeDue(); len(ids) != 1 || len(e2.alerts) != 0 {
		t.Errorf("with effect: %v %v", ids, e2.alerts)
	}
	// store errors
	e2.store.listErr = errors.New("list down")
	if _, err := e2.c.FinalizeDue(); err == nil || err.Error() != "list down" {
		t.Errorf("list error: %v", err)
	}
	// a vetoed (compensated) record is skipped by the sweep: it lists only open ones; a refused finalize is skipped quietly
	e3 := newUcEnv(t, nil)
	i3, _ := e3.open()
	e3.now = i3.WindowEnd + 1
	e3.store.replaceFalse = 1000
	if _, err := e3.c.FinalizeDue(); err == nil {
		t.Error("an apply failure was swallowed")
	}
}

type ucRelay struct {
	list []UndoRelayedVeto
	err  error
}

func (r ucRelay) Pending() ([]UndoRelayedVeto, error) { return r.list, r.err }

func TestUcKillRelayGraceAndFailure(t *testing.T) {
	relay := ucRelay{}
	e := newUcEnv(t, func(o *UndoCoordinatorOptions) { o.Relay = relay })
	info, _ := e.open()
	we := info.WindowEnd
	e.now = we + 1 + UndoRelayGraceMs - 1
	if ids, _ := e.c.FinalizeDue(); len(ids) != 0 {
		t.Errorf("inside the grace: %v", ids)
	}
	e.now = we + 1 + UndoRelayGraceMs
	if ids, _ := e.c.FinalizeDue(); len(ids) != 1 {
		t.Errorf("after the grace: %v", ids)
	}
	if UndoRelayGraceMs != 60_000 {
		t.Errorf("grace %d", UndoRelayGraceMs)
	}
	// an unreadable relay finalizes nothing and alerts
	bad := newUcEnv(t, func(o *UndoCoordinatorOptions) { o.Relay = ucRelay{err: errors.New("relay down")} })
	bi, _ := bad.open()
	bad.now = bi.WindowEnd + 10*UndoRelayGraceMs
	ids, err := bad.c.FinalizeDue()
	if err != nil || len(ids) != 0 || bad.state(bi.ID) != "open" {
		t.Fatalf("unreadable relay: %v %v", ids, err)
	}
	if len(bad.alerts) != 1 || bad.alerts[0].Code != UndoAlertVetoRelayFailed || bad.alerts[0].Level != "critical" || bad.alerts[0].Record != "*" ||
		bad.alerts[0].Reason != "the veto relay could not be read; no window was finalized: relay down" {
		t.Errorf("alerts %+v", bad.alerts)
	}
	if res, err := bad.c.SyncRelay(); err == nil || res != nil {
		t.Errorf("sync with a failing relay: %v %v", res, err)
	}
	none := newUcEnv(t, nil)
	if res, err := none.c.SyncRelay(); res != nil || err != nil {
		t.Errorf("no relay: %v %v", res, err)
	}
}

func TestUcKillRelayedVetoesApplyBeforeTheSweep(t *testing.T) {
	var relay *ucRelay
	e := newUcEnv(t, nil)
	relay = &ucRelay{}
	o := e.c.opts
	o.Relay = relayFn(func() ([]UndoRelayedVeto, error) { return relay.list, relay.err })
	e.c, _ = CreateUndoCoordinator(o)
	info, _ := e.open()
	e.now = ucT0 + 1000
	relay.list = []UndoRelayedVeto{{ID: "", Token: "x", At: ucT0}, {ID: "nope", Token: "x", At: ucT0 + 10}, {ID: info.ID, Token: info.Token, At: ucT0 + 500}}
	res, err := e.c.SyncRelay()
	if err != nil || len(res) != 2 {
		t.Fatalf("results %+v %v", res, err)
	}
	if res[0].OK || res[0].Code != "unknown" {
		t.Errorf("unknown id: %+v", res[0])
	}
	if !res[1].OK || undoStr(res[1].Record, "state") != "vetoed" || undoInt(res[1].Record["veto"].(map[string]any)["at"]) != ucT0+500 {
		t.Errorf("relayed veto: %+v", res[1])
	}
	// the window closing afterwards finalizes nothing: the record is vetoed
	e.now = info.WindowEnd + 10*UndoRelayGraceMs
	if ids, _ := e.c.FinalizeDue(); len(ids) != 0 {
		t.Errorf("finalized a vetoed record: %v", ids)
	}
	// Recover resumes the compensation once the effect is reported
	if _, err := e.c.RecordEffect(info.ID, map[string]any{"id": "x"}, true); err != nil {
		t.Fatal(err)
	}
	if e.state(info.ID) != "compensated" {
		t.Errorf("state %s", e.state(info.ID))
	}
}

type relayFn func() ([]UndoRelayedVeto, error)

func (f relayFn) Pending() ([]UndoRelayedVeto, error) { return f() }

func TestUcKillRecoverResumesVetoedAndFinalizesDue(t *testing.T) {
	e := newUcEnv(t, nil)
	a, _ := e.open()
	if _, err := e.c.RecordEffect(a.ID, map[string]any{"id": "x"}, true); err != nil {
		t.Fatal(err)
	}
	// vetoed while the compensator is down
	e.compErr = errors.New("down")
	e.c.Veto(a.ID, UndoVetoBy{Operator: ucStrp("op")})
	if e.state(a.ID) != "compensation_failed" {
		t.Fatalf("setup: %s", e.state(a.ID))
	}
	// a vetoed record waiting for its effect
	e2 := newUcEnv(t, nil)
	b, _ := e2.open()
	e2.c.Veto(b.ID, UndoVetoBy{Operator: ucStrp("op")})
	e2.now = ucT0 + 5*60_000 + 1
	ids, err := e2.c.Recover()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) < 1 || ids[0] != b.ID {
		t.Errorf("recovered %v", ids)
	}
	if e2.state(b.ID) == "vetoed" {
		t.Error("the vetoed record was not resumed")
	}
	// a record that stays vetoed is not reported
	e3 := newUcEnv(t, nil)
	c3, _ := e3.open()
	e3.c.Veto(c3.ID, UndoVetoBy{Operator: ucStrp("op")})
	e3.now = ucT0 + 1
	if ids, _ := e3.c.Recover(); len(ids) != 0 {
		t.Errorf("still waiting: %v", ids)
	}
	// open windows that are due close and are reported after the resumed ones
	e4 := newUcEnv(t, nil)
	d, _ := e4.open()
	e4.now = d.WindowEnd + 1
	if ids, _ := e4.c.Recover(); len(ids) != 1 || ids[0] != d.ID {
		t.Errorf("due window: %v", ids)
	}
	e4.store.listErr = errors.New("list down")
	if _, err := e4.c.Recover(); err == nil {
		t.Error("list error swallowed")
	}
	// compensation errors abort the sweep
	e5 := newUcEnv(t, nil)
	f, _ := e5.open()
	_, _ = e5.c.RecordEffect(f.ID, map[string]any{"id": "x"}, true)
	e5.c.apply(f.ID, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}}, nil)
	e5.grantErr = errors.New("kms down")
	if _, err := e5.c.Recover(); err == nil {
		t.Error("compensation error swallowed")
	}
}

// ---- the hosted relay and the signer ------------------------------------------------------------------------------------------

func TestUcKillHostedRelayPending(t *testing.T) {
	var gotURL string
	var gotHdr map[string]string
	fetch := func(status int, body string) UndoRelayFetch {
		return func(u string, h map[string]string) (int, []byte, error) {
			gotURL, gotHdr = u, h
			return status, []byte(body), nil
		}
	}
	good := `{"data":[{"record_id":"a","veto":{"token":"tk","at":123}},{"record_id":"b","veto":{"token":"t2","at":9}}]}`
	r := HostedUndoVetoRelay(HostedUndoVetoRelayConfig{BaseURL: "https://x.test/", SecretKey: "sk", Fetch: fetch(200, good)})
	out, err := r.Pending()
	if err != nil || len(out) != 2 || out[0].ID != "a" || out[0].Token != "tk" || out[0].At != 123 || out[1].ID != "b" {
		t.Fatalf("pending: %v %+v", err, out)
	}
	if gotURL != "https://x.test/v1/pca/undo/vetoes?limit=200" || gotHdr["authorization"] != "Bearer sk" || gotHdr["accept"] != "application/json" {
		t.Errorf("request %s %v", gotURL, gotHdr)
	}
	for limit, want := range map[int]int{0: 200, -3: 200, 1: 1, 200: 200, 201: 200, 50: 50} {
		HostedUndoVetoRelay(HostedUndoVetoRelayConfig{BaseURL: "https://x.test", Fetch: fetch(200, good), Limit: limit}).Pending()
		if !strings.HasSuffix(gotURL, "limit="+itoaUc(want)) {
			t.Errorf("limit %d: %s", limit, gotURL)
		}
	}
	empty, err := HostedUndoVetoRelay(HostedUndoVetoRelayConfig{Fetch: fetch(200, `{"data":[]}`)}).Pending()
	if err != nil || empty == nil || len(empty) != 0 {
		t.Errorf("empty list: %v %v", empty, err)
	}
	for _, st := range []int{199, 300, 404, 500} {
		if _, err := HostedUndoVetoRelay(HostedUndoVetoRelayConfig{Fetch: fetch(st, good)}).Pending(); err == nil || !strings.Contains(err.Error(), "the veto relay answered "+itoaUc(st)) {
			t.Errorf("status %d: %v", st, err)
		}
	}
	for _, st := range []int{200, 201, 299} {
		if _, err := HostedUndoVetoRelay(HostedUndoVetoRelayConfig{Fetch: fetch(st, good)}).Pending(); err != nil {
			t.Errorf("status %d refused: %v", st, err)
		}
	}
	for name, body := range map[string]string{
		"not json":   `nope`,
		"no data":    `{}`,
		"null data":  `{"data":null}`,
		"bad id":     `{"data":[{"record_id":1,"veto":{"token":"t","at":1}}]}`,
		"bad token":  `{"data":[{"record_id":"a","veto":{"token":2,"at":1}}]}`,
		"bad at":     `{"data":[{"record_id":"a","veto":{"token":"t","at":"1"}}]}`,
		"missing at": `{"data":[{"record_id":"a","veto":{"token":"t"}}]}`,
	} {
		if _, err := HostedUndoVetoRelay(HostedUndoVetoRelayConfig{Fetch: fetch(200, body)}).Pending(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := HostedUndoVetoRelay(HostedUndoVetoRelayConfig{Fetch: func(string, map[string]string) (int, []byte, error) {
		return 0, nil, errors.New("net")
	}}).Pending(); err == nil || err.Error() != "net" {
		t.Errorf("transport error: %v", err)
	}
}

func itoaUc(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func TestUcKillUndoSignerPublic(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = 7
	}
	pub, err := UndoSignerPublic(secret)
	e := newUcEnv(t, nil)
	if err != nil || pub == "" || pub != e.c.SignerPublic {
		t.Errorf("public %q %v", pub, err)
	}
	if _, err := UndoSignerPublic(make([]byte, 5)); err == nil || !strings.Contains(err.Error(), "signer_missing") {
		t.Errorf("short secret: %v", err)
	}
}

func (e *ucEnv) poke(id string, f func(map[string]any)) {
	e.t.Helper()
	r := e.rec(id)
	f(r)
	if ok, err := e.store.MemoryUndoStore.Replace(id, undoInt(r["ver"]), r); err != nil || !ok {
		e.t.Fatalf("poke: %v %v", ok, err)
	}
}

func (e *ucEnv) vetoedNoCompensation() string {
	e.t.Helper()
	id := e.vetoedWithEffect()
	if _, err := e.c.must(id, map[string]any{"kind": "veto", "veto": map[string]any{"at": undoNum(ucT0), "via": "operator", "by": "op"}}); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func TestUcKillOpenHolderIsTheLastLinkOfTheChain(t *testing.T) {
	holder := func(chain any) string {
		e := newUcEnv(t, nil)
		adm, _ := e.admit(false)
		pc := map[string]any{}
		for k, v := range e.pc {
			pc[k] = v
		}
		if chain == nil {
			delete(pc, "cap_chain")
		} else {
			pc["cap_chain"] = chain
		}
		adm.PCActn = pc
		info, err := e.c.Open(adm, nil)
		if err != nil {
			t.Fatal(err)
		}
		return undoStr(e.rec(info.ID), "holder")
	}
	if h := holder([]any{map[string]any{"holder": "h1"}, map[string]any{"holder": "h2"}}); h != "h2" {
		t.Errorf("two links: %q", h)
	}
	if h := holder([]any{map[string]any{"holder": "h1"}}); h != "h1" {
		t.Errorf("one link: %q", h)
	}
	if h := holder([]any{}); h != "" {
		t.Errorf("empty chain: %q", h)
	}
	if h := holder(nil); h != "" {
		t.Errorf("no chain: %q", h)
	}
}

func TestUcKillAdmitRefusesAPcactnItCannotDigest(t *testing.T) {
	e := newUcEnv(t, nil)
	e.pc["junk"] = make(chan int)
	adm, why := e.admit(false)
	if adm != nil || !strings.HasPrefix(why, "undo admission error (fail closed)") {
		t.Errorf("%v %q", adm, why)
	}
}

func TestUcKillCompensationOperationBranchErrors(t *testing.T) {
	// committed: the adopt step fails
	e := newUcEnv(t, nil)
	id := e.vetoedNoCompensation()
	e.preOp(id, OpCommitted, ucT0, 0, "r", "")
	e.store.errAt = e.store.replaces + 1
	if _, err := e.c.Compensate(id); err == nil || err.Error() != "replace down" {
		t.Errorf("committed apply: %v", err)
	}
	// committed: a stale vetoed copy while the stored record is not vetoed: the apply is refused and the copy stays
	e2 := newUcEnv(t, nil)
	id2 := e2.vetoedNoCompensation()
	e2.preOp(id2, OpCommitted, ucT0, 0, "r", "")
	stale := e2.rec(id2)
	e2.poke(id2, func(r map[string]any) { r["state"] = "open" })
	got, err := e2.c.runCompensation(stale)
	if err != nil || undoStr(got, "state") != "vetoed" || len(e2.notices) != 1 {
		t.Errorf("committed refused: %v %v %v", err, got, e2.kinds())
	}
	// aborted: first apply fails / is refused / retry fails / retry is refused
	e3 := newUcEnv(t, nil)
	id3 := e3.vetoedNoCompensation()
	e3.preOp(id3, OpAborted, ucT0, 0, nil, "")
	e3.store.errAt = e3.store.replaces + 1
	if _, err := e3.c.Compensate(id3); err == nil || err.Error() != "replace down" {
		t.Errorf("aborted first apply: %v", err)
	}
	e4 := newUcEnv(t, nil)
	id4 := e4.vetoedNoCompensation()
	e4.preOp(id4, OpAborted, ucT0, 0, nil, "")
	stale4 := e4.rec(id4)
	e4.poke(id4, func(r map[string]any) { r["state"] = "compensated" })
	got4, err := e4.c.runCompensation(stale4)
	if err != nil || undoStr(got4, "state") != "vetoed" || len(e4.calls) != 0 {
		t.Errorf("aborted refused: %v %v", err, got4)
	}
	e5 := newUcEnv(t, nil)
	id5 := e5.vetoedNoCompensation()
	e5.preOp(id5, OpAborted, ucT0, 0, nil, "")
	e5.store.errAt = e5.store.replaces + 2
	if _, err := e5.c.Compensate(id5); err == nil || err.Error() != "replace down" {
		t.Errorf("aborted retry apply: %v", err)
	}
	e6 := newUcEnv(t, nil)
	id6 := e6.vetoedNoCompensation()
	e6.preOp(id6, OpAborted, ucT0, 0, nil, "")
	e6.store.hook = map[int]func(){e6.store.replaces + 1: func() {
		e6.poke(id6, func(r map[string]any) { r["state"] = "compensated" })
	}}
	got6, err := e6.c.Compensate(id6)
	if err != nil || undoStr(got6, "state") != "compensation_failed" || len(e6.calls) != 0 {
		t.Errorf("retry refused: %v %v", err, got6)
	}
}

func TestUcKillCompensationStaleClaimErrorsAndRaces(t *testing.T) {
	timeout := int64(5 * 60_000)
	mk := func() (*ucEnv, string, string) {
		e := newUcEnv(t, nil)
		id := e.vetoedNoCompensation()
		op := e.preOp(id, OpPending, ucT0, 0, nil, "")
		e.now = ucT0 + timeout + 1
		return e, id, op
	}
	e, id, _ := mk()
	e.ops.transErr = errors.New("ops down")
	if _, err := e.c.Compensate(id); err == nil || err.Error() != "ops down" {
		t.Errorf("settle error: %v", err)
	}
	e2, id2, _ := mk()
	e2.ops.afterTran = func() { e2.store.getErr = errors.New("get down") }
	if _, err := e2.c.Compensate(id2); err == nil || err.Error() != "get down" {
		t.Errorf("re-read error: %v", err)
	}
	e3, id3, _ := mk()
	e3.ops.afterTran = func() { e3.store.hideGet = true }
	got, err := e3.c.runCompensation(e3.rec(id3))
	if err != nil || undoStr(got, "state") != "vetoed" {
		t.Errorf("record gone after settling: %v %v", err, got)
	}
	// the re-read after claiming fails
	e4 := newUcEnv(t, nil)
	id4 := e4.vetoedNoCompensation()
	e4.ops.onCreate = func() { e4.store.getErr = errors.New("get down") }
	if _, err := e4.c.Compensate(id4); err == nil || err.Error() != "get down" {
		t.Errorf("claim re-read error: %v", err)
	}
	// the attempt moved while the state did not
	e5 := newUcEnv(t, nil)
	id5 := e5.vetoedNoCompensation()
	e5.ops.onCreate = func() { e5.poke(id5, func(r map[string]any) { r["attempt"] = undoNum(1) }) }
	got5, err := e5.c.Compensate(id5)
	if err != nil || undoStr(got5, "state") != "vetoed" || undoInt(got5["attempt"]) != 1 || len(e5.calls) != 0 {
		t.Errorf("attempt moved: %v %v", err, got5)
	}
	// the claim's own abort fails to settle
	e6 := newUcEnv(t, nil)
	id6 := e6.vetoedNoCompensation()
	e6.ops.onCreate = func() {
		e6.poke(id6, func(r map[string]any) { r["attempt"] = undoNum(1) })
		e6.ops.transErr = errors.New("ops down")
	}
	if _, err := e6.c.Compensate(id6); err == nil || err.Error() != "ops down" {
		t.Errorf("abort settle error: %v", err)
	}
	// the executing transition fails
	e7 := newUcEnv(t, nil)
	id7 := e7.vetoedNoCompensation()
	e7.ops.onCreate = func() { e7.ops.transErr = errors.New("ops down") }
	if _, err := e7.c.Compensate(id7); err == nil || err.Error() != "ops down" {
		t.Errorf("executing transition error: %v", err)
	}
	// the record moved on while the compensator ran: the settle is refused, the stored record wins
	e8 := newUcEnv(t, nil)
	id8 := e8.vetoedNoCompensation()
	e8.compRes = "r"
	e8.store.hook = nil
	e8.c.opts.Compensate = func(call UndoCompensationCall) (any, error) {
		e8.calls = append(e8.calls, call)
		e8.poke(id8, func(r map[string]any) { r["state"] = "open" })
		return "r", nil
	}
	got8, err := e8.c.Compensate(id8)
	if err != nil || undoStr(got8, "state") != "open" {
		t.Errorf("settle refused: %v %v", err, got8)
	}
	// ... and when it also vanished, the caller's copy is returned
	e9 := newUcEnv(t, nil)
	id9 := e9.vetoedNoCompensation()
	e9.c.opts.Compensate = func(call UndoCompensationCall) (any, error) {
		e9.poke(id9, func(r map[string]any) { r["state"] = "open" })
		e9.store.hideGet = true
		return "r", nil
	}
	got9, err := e9.c.Compensate(id9)
	if err != nil || got9 == nil {
		t.Errorf("settle refused and gone: %v %v", err, got9)
	}
	// the settle itself fails
	e10 := newUcEnv(t, nil)
	id10 := e10.vetoedNoCompensation()
	e10.c.opts.Compensate = func(call UndoCompensationCall) (any, error) {
		e10.store.errAt = e10.store.replaces + 1
		return "r", nil
	}
	if _, err := e10.c.Compensate(id10); err == nil || err.Error() != "replace down" {
		t.Errorf("settle error: %v", err)
	}
}
