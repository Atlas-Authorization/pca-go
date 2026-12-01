package pca

import (
	"errors"
	"strings"
	"testing"
)

// k8xCatMandate is killFixClosedMandate with the mandate's category allowlist and the charge category chosen by the caller.
func k8xCatMandate(t *testing.T, cats []any, category string) *killMandate {
	t.Helper()
	c := &killMandCfg{amount: 1000, category: &category}
	principal, agent := killFixKey("principal"), killFixKey("agent")
	nowMs := float64(killFixNow)
	n := func(v int64) any { return jsNumber(float64(v)) }
	mandate, err := BuildPaymentMandate(map[string]any{
		"merchants": []any{"m1"}, "categories": cats, "currency": "USD", "perTransactionCap": n(10000), "autoApproveThreshold": n(5000), "cumulativeCap": n(100000),
		"periodMs": n(3_600_000), "now": n(killFixNow), "principalSecret": principal.Seed(), "principalPublic": principal.Public, "agentPublic": agent.Public})
	if err != nil {
		t.Fatalf("k8xCatMandate: BuildPaymentMandate: %v", err)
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
		t.Fatalf("k8xCatMandate: open mandate: %v", err)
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
		t.Fatalf("k8xCatMandate: binding: %v", err)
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

func k8xDropCategory(in *Ap2VerifyPcaBindingInput) {
	n1wEditClaim(in, true, func(c map[string]any) {
		ch := n1wCp(c["charge"].(map[string]any))
		delete(ch, "category")
		c["charge"] = ch
	})
}

func TestAp2BindingK8xNeedsTheDecider(t *testing.T) {
	_, err := Ap2VerifyPcaBinding(Ap2VerifyPcaBindingInput{})
	var be *Ap2PcaBindingError
	if err == nil || errors.As(err, &be) || !strings.Contains(err.Error(), "needs the PCA policy engine as Decide") {
		t.Fatalf("%v", err)
	}
}

func TestAp2BindingK8xCategoryAllowlist(t *testing.T) {
	const refused = "x_pca charge lacks an allowed category"
	m := k8xCatMandate(t, []any{"food"}, "food")
	if res, err := Ap2VerifyPcaBinding(m.Input); err != nil || !res.OK {
		t.Fatalf("an allowed category passes: %+v %v", res, err)
	}
	in := m.Input
	n1wEditClaim(&in, true, func(c map[string]any) {
		ch := n1wCp(c["charge"].(map[string]any))
		ch["category"] = "toys"
		c["charge"] = ch
	})
	if res, err := Ap2VerifyPcaBinding(in); err != nil || res.OK || !strings.Contains(res.Reason, refused) {
		t.Fatalf("a category outside the allowlist: %+v %v", res, err)
	}
	in = m.Input
	k8xDropCategory(&in)
	if res, err := Ap2VerifyPcaBinding(in); err != nil || res.OK || !strings.Contains(res.Reason, refused) {
		t.Fatalf("a charge without a category: %+v %v", res, err)
	}
	two := k8xCatMandate(t, []any{"food", "toys"}, "toys")
	if res, err := Ap2VerifyPcaBinding(two.Input); err != nil || !res.OK {
		t.Fatalf("the second allowed category passes: %+v %v", res, err)
	}
}

func TestAp2BindingK8xTermsWithoutCategoriesAreRefused(t *testing.T) {
	n1wRefused(t, "no categories member", "reading 'length'", func(in *Ap2VerifyPcaBindingInput) {
		n1wEditTerms(in, func(tm map[string]any) { delete(tm, "categories") })
	})
}
