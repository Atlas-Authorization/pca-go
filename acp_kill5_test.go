package pca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestP3xAcpSUndefinedPrintsUndefined(t *testing.T) {
	if got := acpS(acpU); got != "undefined" {
		t.Fatalf("acpS(undefined) = %q", got)
	}
}

func TestP3xAcpExtractKeepsTheTightestCap(t *testing.T) {
	for i, c := range []struct {
		maxes []float64
		want  string
	}{
		{[]float64{50, 200}, "50"},
		{[]float64{100, 50, 200}, "50"},
		{[]float64{200, 50}, "50"},
	} {
		var cav []any
		for _, m := range c.maxes {
			cav = append(cav, AcpSpendCapCaveat(m, nil))
		}
		a, err := AcpExtractPaymentAuthority(cav)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(a["maxAmount"]); got != c.want {
			t.Fatalf("case %d: maxAmount %s, want %s", i, got, c.want)
		}
	}
}

func TestP3xAcpCheckNullishAuthorityReadsCurrency(t *testing.T) {
	req := map[string]any{"amount": json.Number("100"), "currency": "USD", "merchant": "m"}
	for _, authority := range []any{nil, acpU} {
		r, err := AcpCheckPaymentAuthority(authority, req)
		if err == nil || !strings.Contains(err.Error(), "reading 'currency'") || r != nil {
			t.Fatalf("authority %v: (%v, %v)", authority, r, err)
		}
	}
}

func TestP3xAcpMintErrorsReturnNoToken(t *testing.T) {
	tok, err := AcpMintDelegatedPaymentToken(acpKillProof(), nil)
	if err == nil || tok != "" {
		t.Fatalf("nil opts: (%q, %v)", tok, err)
	}
	p := acpKillProof()
	delete(p, "cap_chain")
	tok, err = AcpMintDelegatedPaymentToken(p, acpKillMintOpts())
	if err == nil || tok != "" {
		t.Fatalf("no chain: (%q, %v)", tok, err)
	}
	o := acpKillMintOpts()
	o["expiresAt"] = "x"
	tok, err = AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if err == nil || tok != "" {
		t.Fatalf("expiresAt not finite: (%q, %v)", tok, err)
	}
	o = acpKillMintOpts()
	o["expiresAt"] = json.Number("1600000000000")
	tok, err = AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if err == nil || tok != "" {
		t.Fatalf("expiresAt in the past: (%q, %v)", tok, err)
	}
	// a session with a lone surrogate cannot be canonicalized into the derived jti
	o = acpKillMintOpts()
	delete(o, "jti")
	o["session"] = "\xed\xa0\xbd"
	tok, err = AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if err == nil || tok != "" {
		t.Fatalf("lone surrogate session: (%q, %v)", tok, err)
	}
}

func TestP3xAcpVerifyBoundGrantResultShape(t *testing.T) {
	g := killFixGrant(t)
	pc := killFixPCActn(t, g, killAction{})
	mo := acpKillMintOpts()
	exp, ok := jsNum(pc["exp"])
	if !ok {
		t.Fatalf("the proof exp is not a number: %v", pc["exp"])
	}
	mo["expiresAt"] = json.Number(fmt.Sprintf("%.0f", exp))
	mo["now"] = float64(killFixNow)
	tok, err := AcpMintDelegatedPaymentToken(pc, mo)
	if err != nil {
		t.Fatal(err)
	}
	vo := func() map[string]any {
		o := acpKillVerifyOpts(&acpKillStore{})
		o["now"] = float64(killFixNow)
		o["pcActn"] = pc
		o["grant"] = g.Grant
		o["audience"] = killFixAud
		o["insecureSkipPlanRootCheck"] = true
		return o
	}
	r, err := AcpVerifyDelegatedPaymentToken(tok, vo())
	if err != nil {
		t.Fatal(err)
	}
	pr, _ := r["pcaResult"].(map[string]any)
	if r["ok"] != true || pr["allow"] != true {
		t.Fatalf("bound proof must verify: %v", r)
	}
	if _, has := pr["reason"]; has {
		t.Fatalf("an allowed verdict carries no reason: %v", pr)
	}
	if _, has := r["reason"]; has {
		t.Fatalf("an allowed result carries no reason: %v", r)
	}
	o := vo()
	o["audience"] = "some-other-audience"
	r, err = AcpVerifyDelegatedPaymentToken(tok, o)
	if err != nil {
		t.Fatal(err)
	}
	pr, _ = r["pcaResult"].(map[string]any)
	why, _ := pr["reason"].(string)
	if r["ok"] != false || pr["allow"] != false || why == "" || r["reason"] != "bound proof failed to verify: "+why {
		t.Fatalf("denied proof: %v", r)
	}
}
