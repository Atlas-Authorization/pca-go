package pca

// Shared builders of VALID signed objects for the survivor-kill tests. Every builder reuses the SDK's own producers (MintGrant,
// BuildPCActn, SignPassport, SignIntentProfile, SignIntentRequired, ActionSignBuiltins, the AP2 issuers); nothing is hand-signed.
// Each has a sanity test at the bottom that runs the SDK's own verifier over the output.
//
//   killFixNow                       the fixed clock (epoch ms) every builder uses.
//   killFixKey(label)                deterministic Ed25519 *KeyPair from a label.
//
//   killFixGrant(t, opts...) *killGrant            {Grant, Principal, Agent, GoalCommit, GoalSalt}
//     opts: killGrantPrincipal(k), killGrantAgent(k), killGrantPredicates(p...), killGrantCaveats(c...),
//           killGrantEnvelope(key, value) (extra envelope member: units, tighten, actions, ...), killGrantGoal(s),
//           killGrantSuite(s *SuiteOpts, holderPq string)
//     default: predicate {verb refund, resource orders/*}, DefaultRiskPolicy, agent key signs.
//
//   killFixPCActn(t, g, killAction{Verb, Resource, Params}, opts...) map[string]any   signed by g.Agent, plan root of one node n1
//     Verb/Resource default refund / orders/1, Params default {amount_cents: 500}
//     opts: killActAud(s) (default killFixAud), killActCounter(n) (default 1), killActIat(ms) (default killFixNow),
//           killActTTL(ms), killActExtra(k, v) (signed slot: caution, intent, fresh_at, nonce, ...),
//           killActChain(chain, signer) (delegated chain + its leaf signer), killActSuite(s)
//   killFixA2AOpts(g, pcactn) A2AVerifyOptions     accepts the PCActn: grant, aud, now, plan authorized, revocation hook says ok.
//
//   killFixPassport(t, opts...) *killPassport      {Signed, Issuer, Subject, Now}; Signed is JSON-normalized.
//     opts: killPassOperator(s), killPassModel(s), killPassExp(ms), killPassSuite(s)
//     (*killPassport).Value() map[string]any options for VerifyPassportValue, .Hooks() PassportValueHooks (not revoked),
//     .Typed() PassportOptions for VerifyPassport.
//
//   killFixSignedProfile(t, opts...) *killProfile  {Profile, Owner}; verifies via IntentVerifyIntentProfile(p, nil).
//     opts: killProfID(s), killProfExpires(ms), killProfSuite(s)
//     (no revocation epoch is built: IntentProfileUsable needs one from the caller.)
//
//   killFixIntentRequired(t) *killIntentReq        {Signed, Body, Keys, Site, Omega, Lifted, PCActn, Session, MapDigest, Now}
//     (*killIntentReq).Check() runs IntentWalletCheckIntentRequired and returns {ok: true, vs, cell}. Omega has one verb "pay" with
//     one categorical dimension action.params.mode (fast | other); Lifted is {verb: pay, values: {mode: fast}}.
//
//   killFixAttestedDefs(t) *killDefs               {Defs []any, Pins map, Reviewer, KID}: the built-in gmail.draft (reversible) and
//     gmail.delete defs, confirmed by a pinned reviewer key; gmail.draft compensates gmail.delete.
//     (*killDefs).Op(verb, params) is the {verb, params} operation for ActionUndoPlan(Defs, Pins, op).
//
//   killFixClosedMandate(t, opts...) *killMandate  {Open, Closed, OpenToken, Mandate, Principal, Agent, Now, Input}
//     Input is a complete Ap2VerifyPcaBindingInput that Ap2VerifyPcaBinding accepts (copy it and edit one member per case).
//     opts: killMandAmount(minor), killMandCategory(s)
//     Open / Closed are the processed claim maps (what the verifier takes), not tokens; OpenToken is the real signed open mandate.
//
// Sub-module builders: none needed, everything lives in the root module.

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

const killFixNow int64 = 1_800_000_000_000
const killFixAud = "rs-test"

func killFixKey(label string) *KeyPair {
	s := sha256.Sum256([]byte("kill-fixtures/" + label))
	k, err := KeyPairFromSeed(s[:])
	if err != nil {
		panic(err)
	}
	return k
}

func killFixDigest(label string) string {
	h := sha256.Sum256([]byte("kill-fixtures-digest/" + label))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// ---- grant ---------------------------------------------------------------------------------------------------------------

type killGrant struct {
	Grant                map[string]any
	Principal, Agent     *KeyPair
	GoalCommit, GoalSalt string
}

type killGrantCfg struct {
	principal, agent *KeyPair
	predicates       []any
	caveats          []any
	envelope         map[string]any
	goal             string
	suite            *SuiteOpts
	holderPq         string
}

type killGrantOpt func(*killGrantCfg)

func killGrantPrincipal(k *KeyPair) killGrantOpt { return func(c *killGrantCfg) { c.principal = k } }
func killGrantAgent(k *KeyPair) killGrantOpt     { return func(c *killGrantCfg) { c.agent = k } }
func killGrantPredicates(p ...any) killGrantOpt  { return func(c *killGrantCfg) { c.predicates = p } }
func killGrantCaveats(cv ...any) killGrantOpt    { return func(c *killGrantCfg) { c.caveats = cv } }
func killGrantGoal(g string) killGrantOpt        { return func(c *killGrantCfg) { c.goal = g } }
func killGrantEnvelope(k string, v any) killGrantOpt {
	return func(c *killGrantCfg) { c.envelope[k] = v }
}
func killGrantSuite(s *SuiteOpts, holderPq string) killGrantOpt {
	return func(c *killGrantCfg) { c.suite, c.holderPq = s, holderPq }
}

func killFixGrant(t *testing.T, opts ...killGrantOpt) *killGrant {
	t.Helper()
	c := &killGrantCfg{principal: killFixKey("principal"), agent: killFixKey("agent"), goal: "refund an order", envelope: map[string]any{},
		predicates: []any{map[string]any{"verb": "refund", "resource": "orders/*"}}, caveats: []any{}}
	for _, o := range opts {
		o(c)
	}
	env := map[string]any{"predicates": c.predicates, "caveats": c.caveats, "risk_policy": DefaultRiskPolicy()}
	for k, v := range c.envelope {
		env[k] = v
	}
	r, err := MintGrant(c.principal, c.agent.Public, env, c.goal, "", c.holderPq, c.suite)
	if err != nil {
		t.Fatalf("killFixGrant: %v", err)
	}
	return &killGrant{Grant: r.Grant, Principal: c.principal, Agent: c.agent, GoalCommit: r.GoalCommit, GoalSalt: r.GoalSalt}
}

// ---- PCActn --------------------------------------------------------------------------------------------------------------

type killAction struct {
	Verb, Resource string
	Params         any
}

type killActCfg struct {
	aud     string
	counter int64
	iat     int64
	ttl     int64
	extra   map[string]any
	chain   []map[string]any
	signer  *KeyPair
	suite   *SuiteOpts
}

type killActOpt func(*killActCfg)

func killActAud(a string) killActOpt       { return func(c *killActCfg) { c.aud = a } }
func killActCounter(n int64) killActOpt    { return func(c *killActCfg) { c.counter = n } }
func killActIat(ms int64) killActOpt       { return func(c *killActCfg) { c.iat = ms } }
func killActTTL(ms int64) killActOpt       { return func(c *killActCfg) { c.ttl = ms } }
func killActSuite(s *SuiteOpts) killActOpt { return func(c *killActCfg) { c.suite = s } }
func killActExtra(k string, v any) killActOpt {
	return func(c *killActCfg) { c.extra[k] = v }
}
func killActChain(chain []map[string]any, signer *KeyPair) killActOpt {
	return func(c *killActCfg) { c.chain, c.signer = chain, signer }
}

func killFixPCActn(t *testing.T, g *killGrant, a killAction, opts ...killActOpt) map[string]any {
	t.Helper()
	if a.Verb == "" {
		a.Verb = "refund"
	}
	if a.Resource == "" {
		a.Resource = "orders/1"
	}
	if a.Params == nil {
		a.Params = map[string]any{"amount_cents": 500}
	}
	c := &killActCfg{aud: killFixAud, counter: 1, iat: killFixNow, extra: map[string]any{"nonce": randNonce()}}
	for _, o := range opts {
		o(c)
	}
	if c.chain == nil {
		c.chain, c.signer = []map[string]any{g.Grant}, g.Agent
	}
	digest, err := ParamsDigest(a.Params)
	if err != nil {
		t.Fatalf("killFixPCActn: %v", err)
	}
	node := map[string]any{"id": "n1", "verb": a.Verb, "resource": a.Resource, "params_digest": digest}
	p, err := BuildPCActn(PCActnInput{Grant: g.Grant, Chain: c.chain, Plan: []map[string]any{node}, NodeID: "n1", Params: a.Params, Counter: c.counter,
		Signer: c.signer, Aud: c.aud, Iat: c.iat, TtlMs: c.ttl, Extra: c.extra, Suite: c.suite})
	if err != nil {
		t.Fatalf("killFixPCActn: %v", err)
	}
	return p
}

// killFixA2AOpts accepts a PCActn from killFixPCActn (default options) under the stored grant.
func killFixA2AOpts(g *killGrant, p map[string]any) A2AVerifyOptions {
	now := killFixNow
	plan, _ := p["plan"].(map[string]any)
	return A2AVerifyOptions{Aud: killFixAud, Grant: g.Grant, Now: &now,
		Context:    func(any) map[string]any { return map[string]any{"planAuthorized": true, "plan": plan} },
		Revocation: func(_, _, _ map[string]any) (bool, bool, string) { return true, true, "" }}
}

// ---- passport ------------------------------------------------------------------------------------------------------------

type killPassport struct {
	Signed          map[string]any
	Issuer, Subject *KeyPair
	Now             int64
}

type killPassCfg struct {
	operator, model string
	exp             int64
	suite           *SuiteOpts
}

type killPassOpt func(*killPassCfg)

func killPassOperator(s string) killPassOpt  { return func(c *killPassCfg) { c.operator = s } }
func killPassModel(s string) killPassOpt     { return func(c *killPassCfg) { c.model = s } }
func killPassExp(ms int64) killPassOpt       { return func(c *killPassCfg) { c.exp = ms } }
func killPassSuite(s *SuiteOpts) killPassOpt { return func(c *killPassCfg) { c.suite = s } }

func killFixPassport(t *testing.T, opts ...killPassOpt) *killPassport {
	t.Helper()
	c := &killPassCfg{operator: "acme", model: "m", exp: killFixNow + 3_600_000}
	for _, o := range opts {
		o(c)
	}
	issuer, subject := killFixKey("passport-issuer"), killFixKey("agent")
	pp, err := IssuePassport(map[string]any{"model_id": c.model, "operator": c.operator, "hardware_rooted": false, "issued_at": killFixNow})
	if err != nil {
		t.Fatalf("killFixPassport: %v", err)
	}
	sp, err := SignPassport(pp, issuer, subject.Public, 0, 0, c.exp, nil, c.suite)
	if err != nil {
		t.Fatalf("killFixPassport: %v", err)
	}
	return &killPassport{Signed: sp, Issuer: issuer, Subject: subject, Now: killFixNow + 500}
}

func (p *killPassport) Value() map[string]any {
	return map[string]any{"trustedIssuers": []any{p.Issuer.Public}, "now": jsNumber(float64(p.Now))}
}

func (p *killPassport) Hooks() PassportValueHooks {
	return PassportValueHooks{Revocation: func(string, string, string) (any, error) { return false, nil }}
}

func (p *killPassport) Typed() PassportOptions {
	return PassportOptions{TrustedIssuers: []string{p.Issuer.Public}, NowMs: p.Now, Revoked: func(string, string, string) (bool, error) { return false, nil }}
}

// ---- intent profile ------------------------------------------------------------------------------------------------------

type killProfile struct {
	Profile map[string]any
	Owner   *KeyPair
}

type killProfCfg struct {
	id      string
	expires int64
	suite   *SuiteOpts
}

type killProfOpt func(*killProfCfg)

func killProfID(s string) killProfOpt        { return func(c *killProfCfg) { c.id = s } }
func killProfExpires(ms int64) killProfOpt   { return func(c *killProfCfg) { c.expires = ms } }
func killProfSuite(s *SuiteOpts) killProfOpt { return func(c *killProfCfg) { c.suite = s } }

func killFixSignedProfile(t *testing.T, opts ...killProfOpt) *killProfile {
	t.Helper()
	c := &killProfCfg{id: "prof1", expires: killFixNow + 86_400_000}
	for _, o := range opts {
		o(c)
	}
	owner := killFixKey("profile-owner")
	body := map[string]any{"v": 1, "kind": "pca-intent-profile", "profile_id": c.id, "version": 1, "scope": map[string]any{},
		"standing": map[string]any{"deny": []any{}, "permit": []any{}}, "prior": map[string]any{"observations": []any{}, "maps": []any{}},
		"expires_at": c.expires, "revocation": map[string]any{"epoch_uri": "https://example.test/epoch"}}
	p, err := SignIntentProfile(body, owner, c.suite)
	if err != nil {
		t.Fatalf("killFixSignedProfile: %v", err)
	}
	return &killProfile{Profile: p, Owner: owner}
}

// ---- intent_required -----------------------------------------------------------------------------------------------------

type killIntentReq struct {
	Signed, Body, Omega, Lifted, PCActn map[string]any
	Keys                                []any
	Site                                *KeyPair
	Session, MapDigest                  string
	Now                                 int64
}

func killFixIntentRequired(t *testing.T) *killIntentReq {
	t.Helper()
	g := killFixGrant(t)
	pcactn := killFixPCActn(t, g, killAction{Verb: "pay", Resource: "merchant:m1"})
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "pay", "dims": []any{map[string]any{"path": "action.params.mode", "kind": "cat",
		"values": []any{map[string]any{"kind": "exact", "value": "fast"}, map[string]any{"kind": "other"}}}}}}}
	lifted := map[string]any{"verb": "pay", "values": map[string]any{"action.params.mode": "fast"}}
	vs := IntentVsOf(omega, lifted)
	if vs == nil {
		t.Fatal("killFixIntentRequired: no verb space")
	}
	session, mapDigest := killFixDigest("session"), killFixDigest("map")
	site := killFixKey("site")
	in := map[string]any{"vs": vs, "cell": []any{0.0}, "pcactn": pcactn, "session": session, "mapDigest": mapDigest, "schemaDigest": killFixDigest("schema"),
		"questionId": "q1", "friction": "tap", "deliveredTo": "wallet", "expiresAt": float64(killFixNow + 300_000)}
	signed, err := IntentSignedIntentRequired(in, "site-1", site, nil)
	if err != nil {
		t.Fatalf("killFixIntentRequired: %v", err)
	}
	return &killIntentReq{Signed: signed, Body: IntentRequiredBody(in), Omega: omega, Lifted: lifted, PCActn: pcactn,
		Keys: []any{map[string]any{"kid": "site-1", "alg": "ed25519", "pk": site.Public}}, Site: site, Session: session, MapDigest: mapDigest, Now: killFixNow}
}

func (r *killIntentReq) Check() map[string]any {
	return IntentWalletCheckIntentRequired(r.Signed, r.Keys, jsNumber(float64(r.Now)), r.Session, r.MapDigest, r.Omega, r.Lifted, r.PCActn)
}

// ---- attested action defs ------------------------------------------------------------------------------------------------

type killDefs struct {
	Defs     []any
	Pins     map[string]any
	Reviewer *KeyPair
	KID      string
}

func killFixAttestedDefs(t *testing.T) *killDefs {
	t.Helper()
	reviewer := killFixKey("reviewer")
	var pair []map[string]any
	for _, d := range ActionBuiltinDefs() {
		if d["verb"] == "gmail.draft" || d["verb"] == "gmail.delete" {
			pair = append(pair, d)
		}
	}
	if len(pair) != 2 {
		t.Fatalf("killFixAttestedDefs: builtin pair not found (%d)", len(pair))
	}
	signed, err := ActionSignBuiltins("kill-reviewer", reviewer.Seed(), jsNumber(float64(killFixNow)), nil, pair)
	if err != nil {
		t.Fatalf("killFixAttestedDefs: %v", err)
	}
	defs := make([]any, len(signed))
	for i, d := range signed {
		defs[i] = d
	}
	pins := map[string]any{"keys": []any{map[string]any{"kid": "kill-reviewer", "pk": reviewer.Public, "roles": []any{"reviewer"}}}}
	return &killDefs{Defs: defs, Pins: pins, Reviewer: reviewer, KID: "kill-reviewer"}
}

func (d *killDefs) Op(verb string, params map[string]any) map[string]any {
	return map[string]any{"verb": verb, "params": params}
}

// ---- closed AP2 mandate --------------------------------------------------------------------------------------------------

type killMandate struct {
	Open, Closed, Mandate map[string]any
	OpenToken             string
	Principal, Agent      *KeyPair
	Now                   float64
	Input                 Ap2VerifyPcaBindingInput
}

type killMandCfg struct {
	amount   int64
	category *string
}

type killMandOpt func(*killMandCfg)

func killMandAmount(minor int64) killMandOpt { return func(c *killMandCfg) { c.amount = minor } }
func killMandCategory(s string) killMandOpt  { return func(c *killMandCfg) { c.category = &s } }

func killFixClosedMandate(t *testing.T, opts ...killMandOpt) *killMandate {
	t.Helper()
	c := &killMandCfg{amount: 1000}
	for _, o := range opts {
		o(c)
	}
	principal, agent := killFixKey("principal"), killFixKey("agent")
	nowMs := float64(killFixNow)
	n := func(v int64) any { return jsNumber(float64(v)) }
	mandate, err := BuildPaymentMandate(map[string]any{
		"merchants": []any{"m1"}, "currency": "USD", "perTransactionCap": n(10000), "autoApproveThreshold": n(5000), "cumulativeCap": n(100000),
		"periodMs": n(3_600_000), "now": n(killFixNow), "principalSecret": principal.Seed(), "principalPublic": principal.Public, "agentPublic": agent.Public})
	if err != nil {
		t.Fatalf("killFixClosedMandate: BuildPaymentMandate: %v", err)
	}
	issuer, err := GenerateAp2KeyPair("issuer")
	if err != nil {
		t.Fatal(err)
	}
	agentJwk, err := GenerateAp2KeyPair("agent")
	if err != nil {
		t.Fatal(err)
	}
	payee := map[string]any{"id": "m1", "name": "Merchant One"}
	terms := mandate["terms"].(map[string]any)
	iatSec := float64(killFixNow / 1000)
	expSec := (nowMs + 3_600_000) / 1000
	token, err := Ap2OpenPaymentMandateFromPca(mandate, Ap2FromTermsOptions{Issuer: Ap2Issuer{Key: issuer}, AgentJwk: agentJwk.PublicJwk, Merchants: []any{payee},
		Iat: iatSec, Exp: &expSec}, "ref-1")
	if err != nil {
		t.Fatalf("killFixClosedMandate: open mandate: %v", err)
	}
	constraints, err := Ap2PaymentConstraintsFromTerms(terms, []any{payee}, "ref-1")
	if err != nil {
		t.Fatal(err)
	}
	claim, err := Ap2PcaOpenClaim(mandate)
	if err != nil {
		t.Fatal(err)
	}
	open := map[string]any{"vct": Ap2VctPaymentOpen, "constraints": constraints, "cnf": map[string]any{"jwk": agentJwk.PublicJwk}, "x_pca": claim,
		"iat": jsNumber(iatSec), "exp": jsNumber(expSec)}
	amount := map[string]any{"amount": n(c.amount), "currency": "USD"}
	binding, err := Ap2BuildPcaPaymentBinding(Ap2PcaPaymentBindingInput{Mandate: mandate, Open: token, AgentJwk: agentJwk.PublicJwk, AgentSecret: agent.Seed(),
		Audience: killFixAud, Counter: 1, TransactionID: "tx-1", Payee: payee, Amount: amount, InstrumentID: "inst-1", Category: c.category, Now: &nowMs})
	if err != nil {
		t.Fatalf("killFixClosedMandate: binding: %v", err)
	}
	closed := map[string]any{"vct": Ap2VctPayment, "transaction_id": "tx-1", "payee": payee, "payment_amount": amount,
		"payment_instrument": map[string]any{"id": "inst-1"}, "x_pca": binding}
	hop, err := Ap2ParseSdJwtHop(token)
	if err != nil {
		t.Fatal(err)
	}
	openHash, err := Ap2SdHashOf(hop, "")
	if err != nil {
		t.Fatal(err)
	}
	// the same sd_hash the binding builder committed its nonce to
	in := Ap2VerifyPcaBindingInput{Open: open, Closed: closed, OpenHash: openHash, ExpectedPrincipal: principal.Public, Audience: killFixAud, Now: &nowMs,
		Mandate: mandate, Decide: NativeChargeDecider}
	return &killMandate{Open: open, Closed: closed, Mandate: mandate, OpenToken: token, Principal: principal, Agent: agent, Now: nowMs, Input: in}
}

// ---- sanity: the SDK's own verifiers accept every builder's output -------------------------------------------------------------

func TestKillFixGrantAndPCActnVerify(t *testing.T) {
	g := killFixGrant(t)
	if why, ok := VerifyChain([]any{g.Grant}, g.Principal.Public, true); !ok {
		t.Fatalf("grant chain refused: %s", why)
	}
	p := killFixPCActn(t, g, killAction{})
	v, err := verifyCoreSkipPlan(p, g.Grant, killFixNow, killFixAud)
	if err != nil || !v.Allow {
		t.Fatalf("PCActn refused: %v %s", err, v.Reason)
	}
	// the other knobs still produce a valid action
	p2 := killFixPCActn(t, g, killAction{Verb: "refund", Resource: "orders/9", Params: map[string]any{"amount_cents": 1}}, killActCounter(7), killActAud("other"), killActIat(killFixNow+5))
	if v, err := verifyCoreSkipPlan(p2, g.Grant, killFixNow+5, "other"); err != nil || !v.Allow {
		t.Fatalf("PCActn with knobs refused: %v %s", err, v.Reason)
	}
}

func TestKillFixA2AVerify(t *testing.T) {
	g := killFixGrant(t)
	p := killFixPCActn(t, g, killAction{})
	res, err := a2acVerifyPca(p, killFixA2AOpts(g, p), nil)
	if err != nil || res["ok"] != true {
		t.Fatalf("a2a refused: %v %v", res, err)
	}
}

func TestKillFixPassportVerify(t *testing.T) {
	p := killFixPassport(t)
	if why := VerifyPassport(p.Signed, p.Typed()); why != "" {
		t.Fatalf("passport refused: %s", why)
	}
	if v := VerifyPassportValue(p.Signed, p.Value(), p.Hooks()); v["ok"] != true {
		t.Fatalf("passport value refused: %v", v)
	}
}

func TestKillFixSignedProfileVerify(t *testing.T) {
	p := killFixSignedProfile(t)
	if v := IntentVerifyIntentProfile(p.Profile, nil); v["ok"] != true {
		t.Fatalf("profile refused: %v", v)
	}
}

func TestKillFixIntentRequiredVerify(t *testing.T) {
	r := killFixIntentRequired(t)
	if v := WalletVerifyIntentRequired(r.Signed, r.Keys, jsNumber(float64(r.Now))); v["ok"] != true {
		t.Fatalf("intent_required refused by the wallet verifier: %v", v)
	}
	if v := r.Check(); v["ok"] != true {
		t.Fatalf("intent_required refused by the wallet check: %v", v)
	}
}

func TestKillFixAttestedDefsUndo(t *testing.T) {
	d := killFixAttestedDefs(t)
	for _, x := range d.Defs {
		if !defConfirmed(x.(map[string]any), coreRegistry, d.Pins) {
			t.Fatalf("def %v is not confirmed", x.(map[string]any)["verb"])
		}
	}
	plan := ActionUndoPlan(d.Defs, d.Pins, d.Op("gmail.draft", map[string]any{"to": "a@example.com", "subject": "s", "body": "b"}))
	if plan == nil {
		t.Fatal("no undo plan for the confirmed reversible draft")
	}
	if comp, _ := plan["compensation"].(map[string]any); comp["verb"] != "gmail.delete" {
		t.Fatalf("compensation: %v", plan["compensation"])
	}
}

func TestKillFixClosedMandateVerify(t *testing.T) {
	m := killFixClosedMandate(t)
	res, err := Ap2VerifyPcaBinding(m.Input)
	if err != nil || !res.OK {
		t.Fatalf("closed mandate refused: %v %s", err, res.Reason)
	}
	small := killFixClosedMandate(t, killMandAmount(500))
	if res, err := Ap2VerifyPcaBinding(small.Input); err != nil || !res.OK {
		t.Fatalf("closed mandate with the amount knob refused: %v %s", err, res.Reason)
	}
}
