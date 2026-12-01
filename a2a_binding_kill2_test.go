package pca

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
)

func n2wAllChecks() map[string]bool {
	m := map[string]bool{}
	for _, n := range A2ADefaultRequiredChecks {
		m[n] = true
	}
	return m
}

func n2wChain() (map[string]any, map[string]any) {
	root := map[string]any{"issuer": "iss", "marker": "root"}
	return map[string]any{"cap_chain": []any{root}}, root
}

func TestN2wA2AVerifyPcaPassesGrantAndContext(t *testing.T) {
	p, _ := n2wChain()
	var gotGrant, gotCtx map[string]any
	verify := func(_, grant, ctx map[string]any) A2AVerdict {
		gotGrant, gotCtx = grant, ctx
		return A2AVerdict{Allow: true, Checks: n2wAllChecks()}
	}
	iss := "iss"
	res, err := a2acVerifyPca(p, A2AVerifyOptions{ExpectedRootIssuer: &iss, Verify: verify}, nil)
	if err != nil || res["ok"] != true {
		t.Fatalf("%v %v", res, err)
	}
	if gotGrant["marker"] != "root" {
		t.Errorf("with no stored grant the chain root is the grant: %v", gotGrant)
	}
	if gotCtx == nil || len(gotCtx) != 0 {
		t.Errorf("with no Context hook the verdict source sees an empty, non-nil context: %#v", gotCtx)
	}
	stored := map[string]any{"marker": "stored"}
	o := A2AVerifyOptions{Grant: stored, Verify: verify, Context: func(any) map[string]any { return map[string]any{"m": "ctx"} }}
	if res, err = a2acVerifyPca(p, o, nil); err != nil || res["ok"] != true {
		t.Fatalf("%v %v", res, err)
	}
	if gotGrant["marker"] != "stored" || gotCtx["m"] != "ctx" {
		t.Errorf("the stored grant and the Context result are what the verdict source sees: %v %v", gotGrant, gotCtx)
	}
	o.Context = func(any) map[string]any { return nil }
	if _, err = a2acVerifyPca(p, o, nil); err != nil || gotCtx == nil {
		t.Errorf("a nil Context result becomes an empty context: %#v %v", gotCtx, err)
	}
}

func TestN2wA2AVerifyPcaRequiredChecks(t *testing.T) {
	p, _ := n2wChain()
	run := func(v A2AVerdict, req []string, extra []string) map[string]any {
		o := A2AVerifyOptions{Grant: map[string]any{}, RequireChecks: req, Verify: func(_, _, _ map[string]any) A2AVerdict { return v }}
		res, err := a2acVerifyPca(p, o, extra)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := run(A2AVerdict{Allow: true, Checks: map[string]bool{"only": true}}, []string{"only"}, nil); r["ok"] != true {
		t.Errorf("custom required checks replace the defaults: %v", r)
	}
	if r := run(A2AVerdict{Allow: true, Checks: map[string]bool{}}, nil, nil); r["ok"] != false {
		t.Errorf("nil required checks means the defaults: %v", r)
	}
	if r := run(A2AVerdict{Allow: true, Checks: map[string]bool{}}, []string{}, nil); r["ok"] != true {
		t.Errorf("an empty (non-nil) list requires nothing: %v", r)
	}
	if r := run(A2AVerdict{Allow: true, Checks: n2wAllChecks()}, nil, []string{"extra"}); r["ok"] != false {
		t.Errorf("an extra required check that is missing denies: %v", r)
	}
	withExtra := n2wAllChecks()
	withExtra["extra"] = true
	if r := run(A2AVerdict{Allow: true, Checks: withExtra}, nil, []string{"extra"}); r["ok"] != true {
		t.Errorf("an extra required check that holds allows: %v", r)
	}
	failing := n2wAllChecks()
	failing[A2ADefaultRequiredChecks[0]] = false
	if r := run(A2AVerdict{Allow: true, Checks: failing}, nil, nil); r["ok"] != false {
		t.Errorf("a failing required check denies even when the verdict allows: %v", r)
	}
	if r := run(A2AVerdict{Allow: false, Checks: n2wAllChecks()}, nil, nil); r["ok"] != false {
		t.Errorf("a refusing verdict denies even when every check holds: %v", r)
	}
}

func TestN2wA2AVerifyPcaReasons(t *testing.T) {
	p, _ := n2wChain()
	run := func(reasons ...string) map[string]any {
		o := A2AVerifyOptions{Grant: map[string]any{}, Verify: func(_, _, _ map[string]any) A2AVerdict {
			return A2AVerdict{Allow: false, Checks: n2wAllChecks(), Reasons: reasons}
		}}
		res, err := a2acVerifyPca(p, o, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	r := run("", "bad", "")
	rs, _ := r["result"].(map[string]any)["reasons"].([]any)
	if r["ok"] != false || r["reason"] != "bad" || len(rs) != 1 || rs[0] != "bad" {
		t.Errorf("empty reasons are dropped: %v", r)
	}
	if r := run("a", "b"); r["reason"] != "a; b" {
		t.Errorf("reasons are joined: %v", r["reason"])
	}
	r = run()
	if r["reason"] != "PCActn verification failed" || r["result"].(map[string]any)["reason"] != "PCActn verification failed" {
		t.Errorf("no reason: %v", r)
	}
}

func n2wCard(params map[string]any) any {
	return map[string]any{"capabilities": map[string]any{"extensions": []any{A2APcaExtensionDeclaration(params, false)}}}
}

func TestN2wA2AReadPcaExtensionBounds(t *testing.T) {
	suites := func(n int) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, "s"+strconv.Itoa(i))
		}
		return out
	}
	if r := A2AReadPcaExtension(n2wCard(map[string]any{"aud": "a", "suites": suites(16)})); r["ok"] != true {
		t.Errorf("16 suites are allowed: %v", r)
	}
	if r := A2AReadPcaExtension(n2wCard(map[string]any{"aud": "a", "suites": suites(17)})); r["ok"] != false || r["code"] != "bad_params" {
		t.Errorf("17 suites are refused: %v", r)
	}
	if r := A2AReadPcaExtension(n2wCard(map[string]any{"aud": "a", "policy_digest": strings.Repeat("a", 128)})); r["ok"] != true {
		t.Errorf("a 128-character policy digest is allowed: %v", r)
	}
	if r := A2AReadPcaExtension(n2wCard(map[string]any{"aud": "a", "policy_digest": strings.Repeat("a", 129)})); r["ok"] != false || r["code"] != "bad_params" {
		t.Errorf("a 129-character policy digest is refused: %v", r)
	}
}

func TestN2wA2AReadAuthRequiredNeedWithoutNeed(t *testing.T) {
	task := map[string]any{"status": map[string]any{"message": map[string]any{"metadata": map[string]any{}}}}
	if r := A2AReadAuthRequiredNeed(task); r != nil {
		t.Fatalf("a status message with no parked need reads as nil: %v", r)
	}
}

func TestN2wA2ANullInputsAreErrors(t *testing.T) {
	const msg = "Cannot read properties of null"
	if r, err := A2ACheckPushNotification(nil, map[string]any{"token": "x"}); err == nil || err.Error() != msg || r != nil {
		t.Errorf("push, nil expected: %v %v", r, err)
	}
	if r, err := A2ACheckPushNotification(map[string]any{"taskId": "t"}, nil); err == nil || err.Error() != msg || r != nil {
		t.Errorf("push, nil delivered: %v %v", r, err)
	}
	pca := map[string]any{"cap_chain": []any{}}
	if r, err := A2APaymentMandateFromPca(nil, map[string]any{}); err == nil || err.Error() != msg || r != nil {
		t.Errorf("mandate, nil pca: %v %v", r, err)
	}
	if r, err := A2APaymentMandateFromPca(pca, nil); err == nil || err.Error() != msg || r != nil {
		t.Errorf("mandate, nil options: %v %v", r, err)
	}
}

func TestN2wA2ASignTaskReceiptPrevNeedsCanonicalForm(t *testing.T) {
	prev := map[string]any{"task_id": "t1", "state": "TASK_STATE_WORKING", "seq": json.Number("1"), "x": math.NaN()}
	o := map[string]any{"taskId": "t1", "state": "TASK_STATE_WORKING", "issuedAt": json.Number("1000"), "chainIds": []any{"c1"}, "prev": prev}
	r, err := A2ASignTaskReceipt(make([]byte, 32), o)
	if err == nil || r != nil || err.Error() != "signTaskReceipt: prev has no canonical form" {
		t.Fatalf("%v %v", r, err)
	}
}

type n2wMandateFix struct {
	g      *killGrant
	pca    map[string]any
	params map[string]any
	opts   A2AVerifyOptions
	cs     map[string]any
	mand   map[string]any
}

func n2wMandate(t *testing.T, extra map[string]any) n2wMandateFix {
	t.Helper()
	params := map[string]any{"amount": json.Number("500"), "currency": "USD", "merchant": "m1", "payment_method": map[string]any{"type": "card"}}
	g := killFixGrant(t)
	pca := killFixPCActn(t, g, killAction{Params: params})
	in := map[string]any{"amount": map[string]any{"currency": "USD", "value": json.Number("500")}, "paymentMethod": map[string]any{"type": "card"}, "merchant": "m1"}
	for k, v := range extra {
		in[k] = v
	}
	m, err := A2APaymentMandateFromPca(pca, in)
	if err != nil {
		t.Fatal(err)
	}
	o := killFixA2AOpts(g, pca)
	plan := pca["plan"]
	o.Context = func(any) map[string]any { return map[string]any{"params": params, "planAuthorized": true, "plan": plan} }
	return n2wMandateFix{g: g, pca: pca, params: params, opts: o, cs: m["credentialSubject"].(map[string]any), mand: m}
}

func n2wCopy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestN2wA2APaymentMandateVerifies(t *testing.T) {
	f := n2wMandate(t, nil)
	res, err := A2AVerifyPaymentMandate(f.mand, f.pca, f.opts)
	if err != nil || res["ok"] != true {
		t.Fatalf("a mandate built from the PCActn must verify: %v %v", res, err)
	}
	if why := a2acMandateBindingError(f.cs, f.pca, f.params, f.opts); why != "" {
		t.Fatalf("binding error %q", why)
	}
	// no Context hook: the opened params are required, and nothing panics
	noCtx := f.opts
	noCtx.Context = nil
	res, err = A2AVerifyPaymentMandate(f.mand, f.pca, noCtx)
	if err != nil || res["ok"] != false || res["reason"] != "context.params (the PCActn params plaintext) is required to bind the payment mandate" {
		t.Errorf("no context: %v %v", res, err)
	}
	// a PCActn with no canonical form is a malformed pair, not a digest mismatch
	res, err = A2AVerifyPaymentMandate(f.mand, map[string]any{"x": math.NaN()}, f.opts)
	if err != nil || res["ok"] != false || !strings.HasPrefix(res["reason"].(string), "malformed payment mandate or PCActn: ") {
		t.Errorf("unhashable PCActn: %v %v", res, err)
	}
}

func TestN2wA2AMandateBindingErrors(t *testing.T) {
	f := n2wMandate(t, nil)
	if why := a2acMandateBindingError(map[string]any{}, f.pca, f.params, f.opts); why != "payment mandate carries no x_pca binding" {
		t.Errorf("no x_pca: %q", why)
	}
	const pmWhy = "payment mandate payment_method differs from the authorized PCActn params"
	missing := n2wCopy(f.cs)
	delete(missing, "payment_method")
	if why := a2acMandateBindingError(missing, f.pca, f.params, f.opts); why != pmWhy {
		t.Errorf("mandate without payment_method: %q", why)
	}
	differ := n2wCopy(f.cs)
	differ["payment_method"] = map[string]any{"type": "other"}
	if why := a2acMandateBindingError(differ, f.pca, f.params, f.opts); why != pmWhy {
		t.Errorf("different payment_method: %q", why)
	}
	bad := n2wCopy(f.params)
	bad["payment_method"] = math.NaN()
	if why := a2acMandateBindingError(missing, f.pca, bad, f.opts); why != pmWhy {
		t.Errorf("neither side hashes: %q", why)
	}
	hp := n2wCopy(f.cs)
	hp["human_present"] = true
	if why := a2acMandateBindingError(hp, f.pca, f.params, f.opts); !strings.HasPrefix(why, "payment mandate claims human_present") {
		t.Errorf("unbacked human_present: %q", why)
	}
	notBool := n2wCopy(f.cs)
	notBool["human_present"] = "yes"
	if why := a2acMandateBindingError(notBool, f.pca, f.params, f.opts); why != "payment mandate human_present must be a boolean" {
		t.Errorf("non-boolean human_present: %q", why)
	}
}

func n2wHumanSet(t *testing.T, pca map[string]any) ([]any, map[string]any) {
	t.Helper()
	keys := map[string]*KeyPair{"agent": killFixKey("n2w-agent"), "guardian": killFixKey("n2w-guardian"), "principal": killFixKey("n2w-principal")}
	set := []any{}
	shares := []any{}
	for _, role := range []string{"agent", "guardian", "principal"} {
		set = append(set, map[string]any{"role": role, "publicKey": keys[role].Public})
	}
	for _, role := range []string{"agent", "guardian", "principal"} {
		s, err := GnapStepUpShare(pca, role, keys[role], set, float64(3))
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, s)
	}
	p := n2wCopy(pca)
	p["threshold"] = map[string]any{"shares": shares}
	return set, p
}

func TestN2wA2AHumanPresentWithAllThreeShares(t *testing.T) {
	f := n2wMandate(t, nil)
	set, pcaH := n2wHumanSet(t, f.pca)
	if !a2acHumanPresent(pcaH, set) {
		t.Fatal("agent, guardian and principal shares under the signer set are human-present")
	}
	short := n2wCopy(pcaH)
	short["threshold"] = map[string]any{"shares": pcaH["threshold"].(map[string]any)["shares"].([]any)[:2]}
	if a2acHumanPresent(short, set) {
		t.Error("two shares are not enough")
	}
	// the mandate builder derives human_present from the signer set
	m, err := A2APaymentMandateFromPca(pcaH, map[string]any{"amount": map[string]any{"currency": "USD", "value": json.Number("500")}, "paymentMethod": map[string]any{"type": "card"}, "humanSignerSet": set})
	if err != nil {
		t.Fatal(err)
	}
	if m["credentialSubject"].(map[string]any)["human_present"] != true {
		t.Errorf("human_present: %v", m["credentialSubject"])
	}
	m, err = A2APaymentMandateFromPca(f.pca, map[string]any{"amount": map[string]any{"currency": "USD", "value": json.Number("500")}, "paymentMethod": map[string]any{"type": "card"}, "humanSignerSet": set})
	if err != nil || m["credentialSubject"].(map[string]any)["human_present"] != false {
		t.Errorf("a PCActn with no shares is not human-present: %v %v", m, err)
	}
	// and the binding check admits a human_present claim that the signer set backs
	hp := n2wCopy(f.cs)
	hp["human_present"] = true
	o := f.opts
	o.HumanSignerSet = set
	if why := a2acMandateBindingError(hp, pcaH, f.params, o); why != "" {
		t.Errorf("backed human_present: %q", why)
	}
}
