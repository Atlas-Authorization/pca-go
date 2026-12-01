package pca

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// p5xLone is a lone surrogate in its 3-byte form: no canonical encoding exists for a string holding it.
const p5xLone = "\xed\xa0\x80"

const p5xMerchantWhy = "payment mandate merchant differs from the authorized PCActn params"

// p5xNoMerchant is a mandate, its PCActn and params, none of which names a merchant.
func p5xNoMerchant(t *testing.T) (map[string]any, map[string]any, map[string]any, A2AVerifyOptions) {
	t.Helper()
	params := map[string]any{"amount": json.Number("500"), "currency": "USD", "payment_method": map[string]any{"type": "card"}}
	g := killFixGrant(t)
	pca := killFixPCActn(t, g, killAction{Params: params})
	in := map[string]any{"amount": map[string]any{"currency": "USD", "value": json.Number("500")}, "paymentMethod": map[string]any{"type": "card"}}
	m, err := A2APaymentMandateFromPca(pca, in)
	if err != nil {
		t.Fatal(err)
	}
	return m["credentialSubject"].(map[string]any), pca, params, killFixA2AOpts(g, pca)
}

// Two absent merchants agree; one present and one absent do not; two equal merchants agree.
func TestP5xA2AMandateMerchantAbsentOnBothSides(t *testing.T) {
	cs, pca, params, o := p5xNoMerchant(t)
	if why := a2acMandateBindingError(cs, pca, params, o); why != "" {
		t.Fatalf("no merchant on either side: %q", why)
	}
	withM := n2wCopy(cs)
	withM["merchant"] = "m1"
	if why := a2acMandateBindingError(withM, pca, params, o); why != p5xMerchantWhy {
		t.Fatalf("merchant only on the mandate: %q", why)
	}
	pm := n2wCopy(params)
	pm["merchant"] = "m1"
	if why := a2acMandateBindingError(cs, pca, pm, o); why != p5xMerchantWhy {
		t.Fatalf("merchant only on the params: %q", why)
	}
	if why := a2acMandateBindingError(withM, pca, pm, o); why != "" {
		t.Fatalf("equal merchants: %q", why)
	}
}

// A PCActn whose capability chain is an empty list has no leaf holder; the binding says so instead of indexing the list.
func TestP5xA2AMandateEmptyChainHasNoLeaf(t *testing.T) {
	cs, pca, params, o := p5xNoMerchant(t)
	empty := n2wCopy(pca)
	empty["cap_chain"] = []any{}
	if why := a2acMandateBindingError(cs, empty, params, o); why != "payment mandate x_pca.leaf_holder is not the PCActn's" {
		t.Fatalf("got %q", why)
	}
}

// A suite name is at most 64 characters.
func TestP5xA2AReadPcaExtensionSuiteLength(t *testing.T) {
	read := func(n int) map[string]any {
		return A2AReadPcaExtension(n2wCard(map[string]any{"aud": "a", "suites": []any{strings.Repeat("s", n)}}))
	}
	if r := read(64); r["ok"] != true {
		t.Errorf("a 64-character suite is allowed: %v", r)
	}
	if r := read(65); r["ok"] != false || r["code"] != "bad_params" {
		t.Errorf("a 65-character suite is refused: %v", r)
	}
}

// A time that is no instant is refused with no stamp.
func TestP5xA2ANowISORefusals(t *testing.T) {
	for _, now := range []any{"x", float64(1e300)} {
		if s, err := a2acNowISO(now); s != "" || err == nil || err.Error() != "Invalid time value" {
			t.Errorf("%v: %q %v", now, s, err)
		}
	}
	need := map[string]any{"v": float64(1), "kind": "scope", "verb": "refund", "resource": "orders/1"}
	if st, err := A2AAuthRequiredStatus(need, map[string]any{"now": float64(0)}); err != nil || st["state"] != A2ATaskStateAuthRequired {
		t.Fatalf("a valid need and time give a status: %v %v", st, err)
	}
	if st, err := A2AAuthRequiredStatus(need, map[string]any{"now": "x"}); st != nil || err == nil || err.Error() != "Invalid time value" {
		t.Errorf("a bad time: %v %v", st, err)
	}
	if st, err := A2AAuthRequiredStatus(map[string]any{}, map[string]any{"now": float64(0)}); st != nil || err == nil || !strings.HasPrefix(err.Error(), "encodePcaNeed: malformed need") {
		t.Errorf("a bad need: %v %v", st, err)
	}
}

func p5xNeed() map[string]any {
	return map[string]any{"v": float64(1), "kind": "scope", "verb": "refund", "resource": "orders/1"}
}

// The resume gate: a null proof is an error with no code; no proof, another action and the matching action each have their own answer.
func TestP5xA2AResumeGateOfProofAction(t *testing.T) {
	enc, err := EncodePcaNeed(p5xNeed())
	if err != nil {
		t.Fatal(err)
	}
	nd, code := DecodeA2ANeed(enc)
	if code != "" {
		t.Fatalf("decode: %s", code)
	}
	d, err := a2acNeedDigest(nd)
	if err != nil {
		t.Fatal(err)
	}
	gate := func(has bool, proof any) (string, error) {
		o := map[string]any{"state": A2ATaskStateAuthRequired, "needEncoded": enc, "answerNeedDigest": d}
		if has {
			o["proofAction"] = proof
		}
		return A2AResumeGateOf(o)
	}
	if g, err := gate(true, nil); g != "" || err == nil || err.Error() != "Cannot read properties of null (reading 'verb')" {
		t.Errorf("null proof: %q %v", g, err)
	}
	if g, err := gate(false, nil); g != "no_proof" || err != nil {
		t.Errorf("no proof: %q %v", g, err)
	}
	if g, err := gate(true, map[string]any{"verb": "refund", "resource": "orders/2"}); g != "action_mismatch" || err != nil {
		t.Errorf("another resource: %q %v", g, err)
	}
	if g, err := gate(true, map[string]any{"verb": "refund", "resource": "orders/1"}); g != "" || err != nil {
		t.Errorf("the matching action: %q %v", g, err)
	}
}

// A parked task resumes when the answer's PCActn verifies for this agent, and is refused with the verifier's reason when it does not.
func TestP5xA2AResumeAuthRequiredVerifies(t *testing.T) {
	g := killFixGrant(t)
	pca := killFixPCActn(t, g, killAction{})
	enc, err := EncodePcaNeed(p5xNeed())
	if err != nil {
		t.Fatal(err)
	}
	nd, code := DecodeA2ANeed(enc)
	if code != "" {
		t.Fatalf("decode: %s", code)
	}
	task := map[string]any{"id": "t1", "status": map[string]any{"state": A2ATaskStateAuthRequired, "message": map[string]any{"metadata": map[string]any{A2ANeedKey: enc}}}}
	answer, err := A2AAnswerMessage(nd, pca, "m1")
	if err != nil {
		t.Fatal(err)
	}
	res, err := A2AResumeAuthRequired(task, answer, killFixA2AOpts(g, pca))
	if err != nil || res["ok"] != true || res["verification"] == nil {
		t.Fatalf("a verifying answer resumes: %v %v", res, err)
	}
	bad := killFixA2AOpts(g, pca)
	bad.Aud = "other-audience"
	res, err = A2AResumeAuthRequired(task, answer, bad)
	why, _ := res["reason"].(string)
	if err != nil || res["ok"] != false || why == "" || res["verification"] != nil {
		t.Fatalf("a rejected proof does not resume: %v %v", res, err)
	}
}

func p5xHop(t *testing.T, g *killGrant) A2ADelegationHop {
	t.Helper()
	pca := killFixPCActn(t, g, killAction{})
	task, err := A2AAttachPcaToTask(map[string]any{"id": "t1"}, pca)
	if err != nil {
		t.Fatal(err)
	}
	return A2ADelegationHop{Task: task, Opts: killFixA2AOpts(g, pca)}
}

// A second hop must extend the first hop's chain; each verified hop's chain is recorded.
func TestP5xA2AVerifyDelegationChainsExtend(t *testing.T) {
	g := killFixGrant(t)
	res, err := A2AVerifyDelegation([]A2ADelegationHop{p5xHop(t, g), p5xHop(t, g)})
	chains, _ := res["chains"].([]any)
	if err != nil || res["ok"] != true || len(chains) != 2 {
		t.Fatalf("two hops of one chain: %v %v", res, err)
	}
	other := killFixGrant(t, killGrantPrincipal(killFixKey("p5x-other-principal")))
	res, err = A2AVerifyDelegation([]A2ADelegationHop{p5xHop(t, g), p5xHop(t, other)})
	chains, _ = res["chains"].([]any)
	if err != nil || res["ok"] != false || res["failedHop"] != 1 || res["reason"] != "chain_does_not_extend_previous_hop" || len(chains) != 1 {
		t.Fatalf("a hop of another chain: %v %v", res, err)
	}
}

// A null capability in a verified chain is an error, as in the reference.
func TestP5xA2AVerifyDelegationNullCapability(t *testing.T) {
	p := map[string]any{"cap_chain": []any{map[string]any{"id": "a", "issuer": "iss"}, nil}}
	task, err := A2AAttachPcaToTask(map[string]any{"id": "t"}, p)
	if err != nil {
		t.Fatal(err)
	}
	o := A2AVerifyOptions{Grant: map[string]any{}, Verify: func(_, _, _ map[string]any) A2AVerdict { return A2AVerdict{Allow: true, Checks: n2wAllChecks()} }}
	res, err := A2AVerifyDelegation([]A2ADelegationHop{{Task: task, Opts: o}})
	if res != nil || err == nil || err.Error() != "Cannot read properties of null (reading 'id')" {
		t.Fatalf("%v %v", res, err)
	}
}

// Push tokens, push checks and receipts refuse input they cannot encode.
func TestP5xA2APushAndReceiptRefusals(t *testing.T) {
	salt := strings.Repeat("s", 16)
	if tok, err := A2APcaPushToken("t1", []string{p5xLone}, salt); tok != "" || err == nil {
		t.Errorf("a chain id with no canonical form: %q %v", tok, err)
	}
	r, err := A2ACheckPushNotification(map[string]any{"taskId": "t1", "chainIds": []any{float64(1)}, "salt": salt}, map[string]any{"token": "x"})
	if r != nil || err == nil || err.Error() != "chainIds must be strings" {
		t.Errorf("push chainIds: %v %v", r, err)
	}
	base := func() map[string]any {
		return map[string]any{"taskId": "t1", "state": "TASK_STATE_WORKING", "issuedAt": json.Number("1000"), "chainIds": []any{"c1"}}
	}
	secret := make([]byte, 32)
	if rc, err := A2ASignTaskReceipt(secret, base()); err != nil || rc == nil {
		t.Fatalf("a valid receipt: %v %v", rc, err)
	}
	if rc, err := A2ASignTaskReceipt(make([]byte, 31), base()); rc != nil || err == nil || err.Error() != "signTaskReceipt: the secret must be a 32-byte Ed25519 seed" {
		t.Errorf("short secret: %v %v", rc, err)
	}
	o := base()
	o["chainIds"] = []any{"c1", float64(5)}
	if rc, err := A2ASignTaskReceipt(secret, o); rc != nil || err == nil || err.Error() != "signTaskReceipt: chainIds must be strings" {
		t.Errorf("non-string chain id: %v %v", rc, err)
	}
	o = base()
	o["chainIds"] = []any{p5xLone}
	if rc, err := A2ASignTaskReceipt(secret, o); rc != nil || err == nil {
		t.Errorf("chain id with no canonical form: %v %v", rc, err)
	}
	o = base()
	o["taskId"] = p5xLone
	if rc, err := A2ASignTaskReceipt(secret, o); rc != nil || err == nil {
		t.Errorf("task id with no canonical form: %v %v", rc, err)
	}
}

// A mandate cannot be built from a PCActn that has no canonical form.
func TestP5xA2APaymentMandateFromPcaUnhashable(t *testing.T) {
	pca := map[string]any{"action": map[string]any{"verb": "v"}, "x": math.NaN(), "cap_chain": []any{}}
	in := map[string]any{"issuerPublic": "k", "amount": map[string]any{"currency": "USD", "value": json.Number("1")}, "paymentMethod": map[string]any{}}
	if m, err := A2APaymentMandateFromPca(pca, in); m != nil || err == nil {
		t.Fatalf("%v %v", m, err)
	}
}

// A mandate with a null part reads as malformed, naming the member that could not be read.
func TestP5xA2AVerifyPaymentMandateMalformedParts(t *testing.T) {
	f := n2wMandate(t, nil)
	const pre = "malformed payment mandate or PCActn: Cannot read properties of null (reading '"
	cases := map[string]any{
		"credentialSubject": nil,
		"x_pca":             map[string]any{"credentialSubject": nil},
		"pcactn_digest":     map[string]any{"credentialSubject": map[string]any{"x_pca": nil}},
	}
	for member, mand := range cases {
		res, err := A2AVerifyPaymentMandate(mand, f.pca, f.opts)
		if err != nil || res["ok"] != false || res["reason"] != pre+member+"')" {
			t.Errorf("%s: %v %v", member, res, err)
		}
	}
}

// The context hook is asked once: the verifier reuses its answer.
func TestP5xA2AVerifyPaymentMandateAsksContextOnce(t *testing.T) {
	f := n2wMandate(t, nil)
	calls := 0
	o := f.opts
	o.Context = func(any) map[string]any {
		calls++
		return map[string]any{"params": f.params, "planAuthorized": true, "plan": f.pca["plan"]}
	}
	res, err := A2AVerifyPaymentMandate(f.mand, f.pca, o)
	if err != nil || res["ok"] != true || calls != 1 {
		t.Fatalf("%v %v after %d calls", res, err, calls)
	}
}

// A share that is not an object is skipped; a share that does not verify, or a missing role, is not human presence.
func TestP5xA2AHumanPresentShares(t *testing.T) {
	f := n2wMandate(t, nil)
	set, pcaH := n2wHumanSet(t, f.pca)
	shares := pcaH["threshold"].(map[string]any)["shares"].([]any)
	with := func(sh []any) map[string]any {
		p := n2wCopy(pcaH)
		p["threshold"] = map[string]any{"shares": sh}
		return p
	}
	if !a2acHumanPresent(with(shares), set) {
		t.Fatal("three verifying shares")
	}
	if !a2acHumanPresent(with(append([]any{"junk"}, shares...)), set) {
		t.Error("a junk entry is skipped, the shares after it still count")
	}
	if a2acHumanPresent(with([]any{shares[0], shares[2]}), set) || a2acHumanPresent(with([]any{shares[1], shares[2]}), set) || a2acHumanPresent(with([]any{shares[0], shares[1]}), set) {
		t.Error("every one of the three roles is needed")
	}
	bad := n2wCopy(shares[2].(map[string]any))
	bad["sig"] = shares[0].(map[string]any)["sig"]
	if a2acHumanPresent(with([]any{shares[0], shares[1], bad}), set) {
		t.Error("a share that does not verify does not count")
	}
}

// A PCActn with no canonical form is never human-present, even when the shares were signed over an empty message.
func TestP5xA2AHumanPresentUnhashablePca(t *testing.T) {
	set := []any{}
	keys := map[string]*KeyPair{}
	roles := []string{"agent", "guardian", "principal"}
	for _, r := range roles {
		keys[r] = killFixKey("p5x-" + r)
		set = append(set, map[string]any{"role": r, "publicKey": keys[r].Public})
	}
	shares := []any{}
	for _, r := range roles {
		s, err := gnapSignShare(r, keys[r], []byte{}, set, float64(3))
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, s)
	}
	pm := map[string]any{"x": math.NaN(), "threshold": map[string]any{"shares": shares}}
	if a2acHumanPresent(pm, set) {
		t.Fatal("no canonical form, no human presence")
	}
}
