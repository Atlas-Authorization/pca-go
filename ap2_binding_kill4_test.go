package pca

import (
	"math"
	"strings"
	"testing"
)

func p5aHook(enforced, ok bool, t *float64, reason string) Ap2PcaHook {
	return func(map[string]any) Ap2PcaHookResult {
		return Ap2PcaHookResult{Enforced: enforced, OK: ok, T: t, Reason: reason}
	}
}

func p5aF(v float64) *float64 { return &v }

// p5aEditClosed edits a shallow copy of the closed mandate.
func p5aEditClosed(in *Ap2VerifyPcaBindingInput, f func(closed map[string]any)) {
	nm := n1wCp(in.Closed)
	f(nm)
	in.Closed = nm
}

func TestP5xBindingCoreRefusalKeepsItsReason(t *testing.T) {
	n1wRefused(t, "wrong audience", "PCActn: audience: ", func(in *Ap2VerifyPcaBindingInput) { in.Audience = "another-rs" })
	res, err := n1wRun(t, func(in *Ap2VerifyPcaBindingInput) { in.Audience = "another-rs" })
	if err != nil || res.OK || strings.Contains(res.Reason, "rejected") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestP5xBindingUsesTheGivenVerificationTime(t *testing.T) {
	later := float64(killFixNow) + 3.15e11 // ten years on
	res, err := n1wRun(t, func(in *Ap2VerifyPcaBindingInput) { in.Now = &later })
	if err != nil || res.OK || !strings.HasPrefix(res.Reason, "PCActn: ") {
		t.Fatalf("a verification time long past the PCActn: %+v %v", res, err)
	}
}

func TestP5xBindingHooksSeeTheVerificationTime(t *testing.T) {
	m := killFixClosedMandate(t)
	in := m.Input
	var seen map[string]any
	in.Attestation = func(ctx map[string]any) Ap2PcaHookResult { seen = ctx; return Ap2PcaHookResult{} }
	if res, err := Ap2VerifyPcaBinding(in); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if seen == nil || !jsStrictEq(seen["nowEpoch"], jsNumber(m.Now)) || seen["pcactn"] == nil || seen["grant"] == nil {
		t.Fatalf("hook context %v", seen)
	}
}

func TestP5xBindingRefusingHooks(t *testing.T) {
	set := map[string]func(in *Ap2VerifyPcaBindingInput, h Ap2PcaHook){
		"attestation": func(in *Ap2VerifyPcaBindingInput, h Ap2PcaHook) { in.Attestation = h },
		"threshold":   func(in *Ap2VerifyPcaBindingInput, h Ap2PcaHook) { in.Threshold = h },
		"revocation":  func(in *Ap2VerifyPcaBindingInput, h Ap2PcaHook) { in.Revocation = h },
	}
	for name, put := range set {
		put := put
		n1wRefused(t, name+" with a reason", "PCActn: "+name+": nope", func(in *Ap2VerifyPcaBindingInput) { put(in, p5aHook(true, false, nil, "nope")) })
		n1wRefused(t, name+" without a reason", "PCActn: "+name+": rejected", func(in *Ap2VerifyPcaBindingInput) { put(in, p5aHook(true, false, nil, "")) })
		if res, err := n1wRun(t, func(in *Ap2VerifyPcaBindingInput) { put(in, p5aHook(false, false, nil, "ignored")) }); err != nil || !res.OK {
			t.Errorf("%s: a hook that enforced nothing must not refuse: %+v %v", name, res, err)
		}
	}
}

func TestP5xBindingOnlyAnEnforcedThresholdHookSatisfiesAStepUp(t *testing.T) {
	const need = "PCA requires a human co-sign for this charge and no verified threshold (t >= 2) was enforced"
	cases := map[string]func(in *Ap2VerifyPcaBindingInput){
		"threshold not enforced":     func(in *Ap2VerifyPcaBindingInput) { in.Threshold = p5aHook(false, true, p5aF(3), "") },
		"threshold neither":          func(in *Ap2VerifyPcaBindingInput) { in.Threshold = p5aHook(false, false, p5aF(3), "") },
		"threshold reports no t":     func(in *Ap2VerifyPcaBindingInput) { in.Threshold = p5aHook(true, true, nil, "") },
		"threshold reports NaN":      func(in *Ap2VerifyPcaBindingInput) { in.Threshold = p5aHook(true, true, p5aF(math.NaN()), "") },
		"attestation reports t":      func(in *Ap2VerifyPcaBindingInput) { in.Attestation = p5aHook(true, true, p5aF(3), "") },
		"revocation reports t":       func(in *Ap2VerifyPcaBindingInput) { in.Revocation = p5aHook(true, true, p5aF(3), "") },
		"attestation t, threshold -": func(in *Ap2VerifyPcaBindingInput) {
			in.Attestation, in.Threshold = p5aHook(true, true, p5aF(3), ""), p5aHook(true, true, nil, "")
		},
	}
	for name, edit := range cases {
		edit := edit
		n1wRefused(t, name, need, func(in *Ap2VerifyPcaBindingInput) { in.Decide = n1wStepUp; edit(in) })
	}
	res, err := n1wRun(t, func(in *Ap2VerifyPcaBindingInput) {
		in.Decide = n1wStepUp
		in.Attestation, in.Threshold = p5aHook(true, true, nil, ""), p5aHook(true, true, p5aF(2), "")
	})
	if err != nil || !res.OK {
		t.Fatalf("an enforced threshold of 2 beside another hook: %+v %v", res, err)
	}
}

func TestP5xBindingPayeeMustBeTheChargedMerchant(t *testing.T) {
	n1wRefused(t, "other payee", "PCActn action is not a charge at this payee", func(in *Ap2VerifyPcaBindingInput) {
		p5aEditClosed(in, func(c map[string]any) {
			payee := n1wCp(c["payee"].(map[string]any))
			payee["id"] = "m2"
			c["payee"] = payee
		})
	})
}

func TestP5xBindingUndefinedChargeMembersAreFaults(t *testing.T) {
	for _, member := range []string{"amount", "currency"} {
		member := member
		n1wRefused(t, "no "+member, "canonical JSON cannot encode an undefined charge member", func(in *Ap2VerifyPcaBindingInput) {
			n1wEditClaim(in, true, func(c map[string]any) {
				ch := n1wCp(c["charge"].(map[string]any))
				delete(ch, member)
				c["charge"] = ch
			})
			p5aEditClosed(in, func(c map[string]any) {
				pa := n1wCp(c["payment_amount"].(map[string]any))
				delete(pa, member)
				c["payment_amount"] = pa
			})
		})
	}
}

func TestP5xBindingChargeMustMatchThePCActnParams(t *testing.T) {
	n1wRefused(t, "other amount", "PCActn params do not commit to the x_pca charge", func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, true, func(c map[string]any) {
			ch := n1wCp(c["charge"].(map[string]any))
			ch["amount"] = jsNumber(999)
			c["charge"] = ch
		})
		p5aEditClosed(in, func(c map[string]any) {
			pa := n1wCp(c["payment_amount"].(map[string]any))
			pa["amount"] = jsNumber(999)
			c["payment_amount"] = pa
		})
	})
}

func TestP5xBindingUnencodableChargeIsAFault(t *testing.T) {
	ch := make(chan int)
	res, err := n1wRun(t, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, true, func(c map[string]any) {
			cc := n1wCp(c["charge"].(map[string]any))
			cc["amount"] = ch
			c["charge"] = cc
		})
		p5aEditClosed(in, func(c map[string]any) {
			pa := n1wCp(c["payment_amount"].(map[string]any))
			pa["amount"] = ch
			c["payment_amount"] = pa
		})
	})
	if err != nil || res.OK || res.Reason == "" || strings.Contains(res.Reason, "commit to the x_pca charge") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestP5xBindingNeedsTheAgentKeyInTheOpenMandate(t *testing.T) {
	n1wRefused(t, "no agent key", "Cannot read properties of", func(in *Ap2VerifyPcaBindingInput) {
		nm := n1wCp(in.Open)
		delete(nm, "cnf")
		in.Open = nm
	})
}
