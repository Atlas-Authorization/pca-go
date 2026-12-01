package pca

import (
	"crypto/sha256"
	"math"
	"strings"
	"testing"
)

type killGpFx struct {
	kp       *KeyPair
	grant    map[string]any
	pcactn   map[string]any
	params   map[string]any
	answered map[string]any
	answer   map[string]any
	log      *GoalPrecedentLog
	space    *GoalSpace
	pol      string
	pd       string
}

func killGpQ(n int64) map[string]any {
	return map[string]any{"k": "q", "q": map[string]any{"u": map[string]any{"k": "money", "ccy": "USD"}, "n": goalNum(n)}}
}

func killGpPcactn(res, pd string) map[string]any {
	return map[string]any{"action": map[string]any{"verb": "pay", "resource": res, "params_digest": pd}}
}

func killGpBuild(t *testing.T, decision string, suite *SuiteOpts) *killGpFx {
	t.Helper()
	fx := &killGpFx{kp: killFixKey("precedent-principal"), grant: map[string]any{"g": "grant"}, params: map[string]any{"amount": killGpQ(5)}, space: &GoalSpace{}}
	var err error
	if fx.pd, err = ParamsDigest(fx.params); err != nil {
		t.Fatal(err)
	}
	fx.pcactn = killGpPcactn("orders/1", fx.pd)
	fx.answered = map[string]any{"pcactn": fx.pcactn, "params": fx.params}
	if fx.pol, err = EscalationPolicyDigest(fx.grant); err != nil {
		t.Fatal(err)
	}
	adig, err := EscalationActionDigest(fx.pcactn)
	if err != nil {
		t.Fatal(err)
	}
	head, err := EscalationHistoryHead(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"v": goalNum(1), "kind": "pca-escalation-answer", "principal": fx.kp.Public, "policy_digest": fx.pol,
		"action_digest": adig, "history_head": head, "decision": decision, "iat": goalNum(1000), "expires_at": goalNum(5000),
		"nonce": strings.Repeat("A", 43)}
	if fx.answer, err = SignArtifact(EscalationAnswerDomain, body, fx.kp, suite); err != nil {
		t.Fatal(err)
	}
	fx.log = NewGoalPrecedentLog([]any{fx.kp.Public})
	return fx
}

func killGpRechain(l *GoalPrecedentLog) {
	var prev any = goalPrecedentGenesis
	for i, e := range l.Entries {
		e["seq"] = goalNum(int64(i))
		e["prev"] = prev
		e["digest"] = goalPrecedentEntryDigest(e)
		prev = e["digest"]
	}
}

func killGpAppended(t *testing.T) *killGpFx {
	t.Helper()
	fx := killGpBuild(t, "allow", nil)
	if r := fx.log.Append(fx.answer, fx.answered, fx.grant, fx.space, goalNum(2000)); r["ok"] != true {
		t.Fatalf("append: %v", r)
	}
	return fx
}

func killGpCase(n int64, withParam bool) map[string]any {
	params := map[string]any{}
	if withParam {
		params["amount"] = killGpQ(n)
	}
	return map[string]any{"act": goalMkAct("pay", "orders/1", params, nil)}
}

func TestKillGpTruthyAndEntryDigest(t *testing.T) {
	if goalPrecedentTruthy(map[string]any{}) || goalPrecedentTruthy([]any{}) || !goalPrecedentTruthy(map[string]any{"a": goalNum(1)}) || !goalPrecedentTruthy([]any{goalNum(1)}) {
		t.Fatal("an empty object or list is false, a non-empty one true")
	}
	base := map[string]any{"seq": goalNum(0), "prev": goalPrecedentGenesis, "kind": "answer"}
	withEmpty := map[string]any{"seq": goalNum(0), "prev": goalPrecedentGenesis, "kind": "answer", "answered": map[string]any{}}
	if goalPrecedentEntryDigest(base) != goalPrecedentEntryDigest(withEmpty) {
		t.Fatal("an empty answered object digests as absent")
	}
	withSome := map[string]any{"seq": goalNum(0), "prev": goalPrecedentGenesis, "kind": "answer", "answered": map[string]any{"a": "b"}}
	if goalPrecedentEntryDigest(base) == goalPrecedentEntryDigest(withSome) {
		t.Fatal("a non-empty answered object is part of the digest")
	}
}

func TestKillGpActionDigest(t *testing.T) {
	if d, ok := goalPrecedentActionDigest("x"); d != "" || ok {
		t.Fatalf("a non-object pcactn: %q %v", d, ok)
	}
	if d, ok := goalPrecedentActionDigest(map[string]any{"a": "b"}); d == "" || !ok {
		t.Fatalf("an object pcactn: %q %v", d, ok)
	}
	if _, err := anlTry(func() any { d, _ := goalPrecedentActionDigest(map[string]any{"a": math.NaN()}); return d }); err == nil {
		t.Fatal("a pcactn that cannot be canonicalized must panic")
	}
}

func TestKillGpAnswerFault(t *testing.T) {
	fx := killGpBuild(t, "allow", nil)
	if got := fx.log.answerFault(fx.answer, fx.answered); got != "" {
		t.Fatalf("a valid answer has no fault: %q", got)
	}
	if got := fx.log.answerFault("x", fx.answered); got != "malformed answer" {
		t.Fatalf("shape: %q", got)
	}
	if got := NewGoalPrecedentLog(nil).answerFault(fx.answer, fx.answered); got != "bad signature" {
		t.Fatalf("unpinned principal: %q", got)
	}
	forged := anlCopy(fx.answer)
	forged["decision"] = "deny"
	if got := fx.log.answerFault(forged, fx.answered); got != "bad signature" {
		t.Fatalf("forged answer: %q", got)
	}
	other := anlCopy(fx.answered)
	other["pcactn"] = killGpPcactn("orders/2", fx.pd)
	if got := fx.log.answerFault(fx.answer, other); got != "answer is bound to another action" {
		t.Fatalf("other action: %q", got)
	}
	hist := anlCopy(fx.answered)
	hist["lastCounter"] = goalNum(5)
	if got := fx.log.answerFault(fx.answer, hist); got != "answer is bound to another history state" {
		t.Fatalf("other history: %q", got)
	}
	par := anlCopy(fx.answered)
	par["params"] = map[string]any{"amount": killGpQ(9)}
	if got := fx.log.answerFault(fx.answer, par); got != "params do not match the signed action" {
		t.Fatalf("other params: %q", got)
	}
	bad := anlCopy(fx.answered)
	bad["params"] = map[string]any{"x": math.NaN()}
	if _, err := anlTry(func() any { return fx.log.answerFault(fx.answer, bad) }); err == nil {
		t.Fatal("params that cannot be digested must panic")
	}
}

func TestKillGpAnswerFaultHybridPin(t *testing.T) {
	seed := sha256.Sum256([]byte("kill-precedent-pq"))
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	fx := killGpBuild(t, "allow", &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq})
	fx.log = NewGoalPrecedentLog([]any{map[string]any{"pk": fx.kp.Public, "pq_pk": pq.Public}})
	if got := fx.log.answerFault(fx.answer, fx.answered); got != "" {
		t.Fatalf("a hybrid answer under a pinned pq key: %q", got)
	}
	fx.log = NewGoalPrecedentLog([]any{map[string]any{"pk": fx.kp.Public}})
	if got := fx.log.answerFault(fx.answer, fx.answered); got != "bad signature" {
		t.Fatalf("a hybrid answer without a pinned pq key: %q", got)
	}
}

func TestKillGpAppendChainLookupRevoke(t *testing.T) {
	fx := killGpAppended(t)
	if !fx.log.VerifyChain(fx.space) || len(fx.log.Entries) != 1 || fx.log.Head() != fx.log.Entries[0]["digest"] {
		t.Fatal("appended chain must verify")
	}
	now := goalNum(2000)
	hit := fx.log.Lookup(fx.pol, fx.space, killGpCase(5, true), now)
	if hit == nil || hit["decision"] != "allow" {
		t.Fatalf("within the ceiling: %v", hit)
	}
	if fx.log.Lookup(fx.pol, fx.space, killGpCase(6, true), now) != nil {
		t.Fatal("beyond the ceiling")
	}
	if fx.log.Lookup(fx.pol, fx.space, killGpCase(0, false), now) != nil {
		t.Fatal("a parameter the witness carried is missing")
	}
	if fx.log.Lookup(fx.pol, fx.space, killGpCase(5, true), goalNum(6000)) != nil {
		t.Fatal("expired")
	}
	e := fx.log.Entries[0]
	rev := goalSignRevocation(map[string]any{"target_entry": e["digest"], "policy_digest": fx.pol, "cell": e["cell"]}, fx.kp)
	if r := fx.log.Revoke(rev); r["ok"] != true {
		t.Fatalf("revoke: %v", r)
	}
	if !fx.log.VerifyChain(fx.space) || fx.log.Lookup(fx.pol, fx.space, killGpCase(5, true), now) != nil {
		t.Fatal("a revoked precedent no longer applies and the chain still verifies")
	}
}

func TestKillGpVerifyChainRejections(t *testing.T) {
	mut := func(f func(e map[string]any)) bool {
		fx := killGpAppended(t)
		f(fx.log.Entries[0])
		killGpRechain(fx.log)
		return fx.log.VerifyChain(fx.space)
	}
	if !mut(func(e map[string]any) {}) {
		t.Fatal("fixture: the rechained entry must verify")
	}
	if mut(func(e map[string]any) { e["answer"] = map[string]any{} }) {
		t.Fatal("an empty answer")
	}
	if mut(func(e map[string]any) { e["answered"] = map[string]any{} }) {
		t.Fatal("an empty answered")
	}
	if mut(func(e map[string]any) { e["answer"] = map[string]any{"x": goalNum(1)} }) {
		t.Fatal("a malformed answer")
	}
	if mut(func(e map[string]any) { e["cell"] = "other" }) {
		t.Fatal("a wrong cell")
	}
	if mut(func(e map[string]any) { delete(e, "ceilings") }) {
		t.Fatal("missing ceilings")
	}
	if mut(func(e map[string]any) { e["ceilings"] = map[string]any{} }) {
		t.Fatal("wrong ceilings")
	}
	if mut(func(e map[string]any) { e["kind"] = "revocation"; e["revocation"] = map[string]any{} }) {
		t.Fatal("an empty revocation")
	}
	if mut(func(e map[string]any) { e["kind"] = "revocation"; e["revocation"] = map[string]any{"x": goalNum(1)} }) {
		t.Fatal("an unsigned revocation")
	}
}

func TestKillGpVerifyChainFailsClosedOnAPanic(t *testing.T) {
	fx := killGpAppended(t)
	fx.log.Entries[0]["answered"] = "not an object"
	if fx.log.VerifyChain(fx.space) {
		t.Fatal("a chain that cannot be recomputed must not verify")
	}
}

func TestKillGpNowClamp(t *testing.T) {
	if got := goalPrecedentNow(goalNum(7)); got != 7 {
		t.Fatalf("got %d", got)
	}
	if got := goalPrecedentNow(1e300); got != int64(maxSafeInt)+1 {
		t.Fatalf("upper clamp: %d", got)
	}
	if got := goalPrecedentNow(-1e300); got != -int64(maxSafeInt)-1 {
		t.Fatalf("lower clamp: %d", got)
	}
	for _, bad := range []any{"x", 1.5, nil} {
		_, err := anlTry(func() any { return goalPrecedentNow(bad) })
		if err == nil || err.Error() != "the verifier clock is not a safe integer (fail closed)" {
			t.Fatalf("%v: %v", bad, err)
		}
	}
}

func TestKillGpAppendFailsClosed(t *testing.T) {
	fx := killGpBuild(t, "allow", nil)
	_, err := anlTry(func() any {
		return fx.log.Append(fx.answer, fx.answered, map[string]any{"g": math.NaN()}, fx.space, goalNum(2000))
	})
	if err == nil {
		t.Fatal("a grant that cannot be digested must panic")
	}
	_, err = anlTry(func() any {
		return fx.log.Append(fx.answer, map[string]any{"pcactn": "str"}, fx.grant, fx.space, goalNum(2000))
	})
	if err == nil || err.Error() != "pcactn is not an object" {
		t.Fatalf("got %v", err)
	}
}

func TestKillGpPushSkipsUndefined(t *testing.T) {
	l := NewGoalPrecedentLog(nil)
	e := l.push(map[string]any{"kind": "answer", "answered": anlUndef})
	if _, has := e["answered"]; has {
		t.Fatal("an undefined member is not recorded")
	}
}

func TestKillGpExportedWrappers(t *testing.T) {
	c, err := GoalCeilingsOf(map[string]any{"amount": killGpQ(5)})
	if err != nil || c["amount|money:USD"] == nil {
		t.Fatalf("ceilings: %v %v", c, err)
	}
	if c, err = GoalCeilingsOf("x"); err == nil || c != nil {
		t.Fatalf("ceilings of a non-object: %v %v", c, err)
	}
	kp := killFixKey("wrapper")
	r, err := GoalSignRevocation(map[string]any{"target_entry": "t"}, kp)
	if err != nil || r["sig"] == nil || r["kind"] != "precedent-revocation" {
		t.Fatalf("sign: %v %v", r, err)
	}
	if r, err = GoalSignRevocation(map[string]any{}, 5); err == nil || r != nil {
		t.Fatalf("sign with a bad secret: %v %v", r, err)
	}
	req := map[string]any{"policy_digest": "p", "action_digest": "a", "history_head": "h"}
	o := map[string]any{"principal": "pr", "decision": "allow", "iat": goalNum(1), "expires_at": goalNum(2), "nonce": "n"}
	b, err := GoalAnswerBodyFor(req, o)
	if err != nil || b["kind"] != "pca-escalation-answer" || b["policy_digest"] != "p" || b["decision"] != "allow" {
		t.Fatalf("body: %v %v", b, err)
	}
	if b, err = GoalAnswerBodyFor(nil, o); err == nil || b != nil {
		t.Fatalf("body of a nil request: %v %v", b, err)
	}
	a := map[string]any{"t": 100.0, "depth": 0.0, "verb": "v", "res": "r1", "params": map[string]any{}}
	ont := map[string]any{"verbs": []any{}, "rels": []any{}}
	res, err := GoalAuthorizeWithPrecedents(killGrGoal(10), ont, "pd", NewGoalPrecedentLog(nil), map[string]any{"act": a}, goalNum(1))
	if err != nil || res["decision"] != "allow" || res["via"] != "policy" {
		t.Fatalf("authorize: %v %v", res, err)
	}
	if res, err = GoalAuthorizeWithPrecedents(nil, ont, "pd", NewGoalPrecedentLog(nil), map[string]any{"act": a}, goalNum(1)); err == nil || res != nil {
		t.Fatalf("authorize with a nil goal: %v %v", res, err)
	}
}
