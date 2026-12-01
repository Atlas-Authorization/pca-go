package pca

import (
	"errors"
	"strings"
	"testing"
)

func n1wCp(m map[string]any) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// n1wEditClaim edits a copy of the open or closed mandate's x_pca claim without touching the fixture's own maps.
func n1wEditClaim(in *Ap2VerifyPcaBindingInput, closed bool, f func(claim map[string]any)) {
	side := &in.Open
	if closed {
		side = &in.Closed
	}
	nm := n1wCp(*side)
	claim := n1wCp(nm["x_pca"].(map[string]any))
	f(claim)
	nm["x_pca"] = claim
	*side = nm
}

func n1wEditTerms(in *Ap2VerifyPcaBindingInput, f func(terms map[string]any)) {
	n1wEditClaim(in, false, func(c map[string]any) {
		terms := n1wCp(c["terms"].(map[string]any))
		f(terms)
		c["terms"] = terms
	})
}

func n1wEditConstraint(t *testing.T, in *Ap2VerifyPcaBindingInput, typ string, f func(c map[string]any)) {
	t.Helper()
	nm := n1wCp(in.Open)
	src := nm["constraints"].([]any)
	list := make([]any, len(src))
	found := false
	for i, c := range src {
		list[i] = c
		if m := c.(map[string]any); m["type"] == typ {
			cm := n1wCp(m)
			f(cm)
			list[i] = cm
			found = true
		}
	}
	if !found {
		t.Fatalf("the fixture has no %s constraint", typ)
	}
	nm["constraints"] = list
	in.Open = nm
}

func n1wRun(t *testing.T, edit func(in *Ap2VerifyPcaBindingInput)) (Ap2PcaBindingResult, error) {
	t.Helper()
	in := killFixClosedMandate(t).Input
	if edit != nil {
		edit(&in)
	}
	return Ap2VerifyPcaBinding(in)
}

func n1wRefused(t *testing.T, name, want string, edit func(in *Ap2VerifyPcaBindingInput)) {
	t.Helper()
	res, err := n1wRun(t, edit)
	if err != nil || res.OK || !strings.Contains(res.Reason, want) {
		t.Errorf("%s: %+v %v, want a refusal containing %q", name, res, err, want)
	}
}

func TestN1wBindingOpenMandateShape(t *testing.T) {
	if res, err := n1wRun(t, nil); err != nil || !res.OK {
		t.Fatalf("baseline: %v %s", err, res.Reason)
	}
	const want = "open mandate carries no x_pca grant"
	n1wRefused(t, "no x_pca", want, func(in *Ap2VerifyPcaBindingInput) {
		nm := n1wCp(in.Open)
		delete(nm, "x_pca")
		in.Open = nm
	})
	n1wRefused(t, "wrong version", want, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, false, func(c map[string]any) { c["v"] = "x" })
	})
	n1wRefused(t, "no grant", want, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, false, func(c map[string]any) { delete(c, "grant") })
	})
	n1wRefused(t, "no terms", want, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, false, func(c map[string]any) { delete(c, "terms") })
	})
}

func TestN1wBindingTermsMatchGrant(t *testing.T) {
	const hashFail, envMismatch, riskMismatch = "canonical hash failed", "x_pca terms do not match the grant envelope", "x_pca terms do not match the grant risk policy"
	n1wRefused(t, "unhashable predicates", hashFail, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditTerms(in, func(tm map[string]any) { tm["merchants"] = []any{killLoneSurrogate} })
	})
	n1wRefused(t, "unhashable caveats", hashFail, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditTerms(in, func(tm map[string]any) { tm["periodEnd"] = killLoneSurrogate })
	})
	n1wRefused(t, "predicates differ", envMismatch, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditTerms(in, func(tm map[string]any) { tm["currency"] = "EUR" })
	})
	n1wRefused(t, "caveats differ", envMismatch, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditTerms(in, func(tm map[string]any) { tm["periodEnd"] = jsNumber(1) })
	})
	n1wRefused(t, "cumulative cap differs", riskMismatch, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditTerms(in, func(tm map[string]any) { tm["cumulativeCap"] = jsNumber(99999) })
	})
}

func TestN1wBindingOpenConstraints(t *testing.T) {
	n1wRefused(t, "bad budget", "budget.max", func(in *Ap2VerifyPcaBindingInput) {
		n1wEditConstraint(t, in, "payment.budget", func(c map[string]any) { c["max"] = jsNumber(-1) })
	})
	n1wRefused(t, "range over the cap", "exceeds the PCA per-transaction cap", func(in *Ap2VerifyPcaBindingInput) {
		n1wEditConstraint(t, in, "payment.amount_range", func(c map[string]any) { c["max"] = jsNumber(1e9) })
	})
}

func TestN1wBindingClosedMandateShape(t *testing.T) {
	const noClaim = "closed mandate carries no x_pca PCActn"
	n1wRefused(t, "no x_pca", noClaim, func(in *Ap2VerifyPcaBindingInput) {
		nm := n1wCp(in.Closed)
		delete(nm, "x_pca")
		in.Closed = nm
	})
	n1wRefused(t, "wrong version", noClaim, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, true, func(c map[string]any) { c["v"] = "x" })
	})
	n1wRefused(t, "no pcactn", noClaim, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, true, func(c map[string]any) { delete(c, "pcactn") })
	})
	n1wRefused(t, "no charge", noClaim, func(in *Ap2VerifyPcaBindingInput) {
		n1wEditClaim(in, true, func(c map[string]any) { delete(c, "charge") })
	})
	for _, k := range []string{"payment_amount", "payee"} {
		k := k
		n1wRefused(t, "no "+k, "closed mandate lacks payment_amount or payee", func(in *Ap2VerifyPcaBindingInput) {
			nm := n1wCp(in.Closed)
			delete(nm, k)
			in.Closed = nm
		})
	}
	const differs = "x_pca charge differs from the mandate payment_amount"
	for _, k := range []string{"amount", "currency"} {
		k := k
		n1wRefused(t, "payment "+k+" differs", differs, func(in *Ap2VerifyPcaBindingInput) {
			nm := n1wCp(in.Closed)
			amt := n1wCp(nm["payment_amount"].(map[string]any))
			if k == "amount" {
				amt[k] = jsNumber(1)
			} else {
				amt[k] = "EUR"
			}
			nm["payment_amount"] = amt
			in.Closed = nm
		})
	}
}

func n1wCopyDecision(d map[string]any) map[string]any { return n1wCp(d) }

func n1wStepUp(in map[string]any) (map[string]any, error) {
	d, err := NativeChargeDecider(in)
	if err != nil {
		return nil, err
	}
	c := n1wCopyDecision(d)
	c["admit"], c["releaseGuardianShare"] = false, true
	return c, nil
}

func n1wHookT(v float64) Ap2PcaHook {
	return func(map[string]any) Ap2PcaHookResult {
		t := v
		return Ap2PcaHookResult{Enforced: true, OK: true, T: &t}
	}
}

func TestN1wBindingDecider(t *testing.T) {
	n1wRefused(t, "decider fault", "decider down", func(in *Ap2VerifyPcaBindingInput) {
		in.Decide = func(map[string]any) (map[string]any, error) { return nil, errors.New("decider down") }
	})
	var seen any
	m := killFixClosedMandate(t)
	in := m.Input
	in.Decide = func(d map[string]any) (map[string]any, error) {
		seen = d["now"]
		return NativeChargeDecider(d)
	}
	if res, err := Ap2VerifyPcaBinding(in); err != nil || !res.OK {
		t.Fatalf("%v %s", err, res.Reason)
	}
	if !jsStrictEq(seen, jsNumber(m.Now)) {
		t.Fatalf("the decider must see the verification time, got %v", seen)
	}
}

func TestN1wBindingStepUpNeedsEnforcedThreshold(t *testing.T) {
	const need = "PCA requires a human co-sign for this charge and no verified threshold (t >= 2) was enforced"
	n1wRefused(t, "no threshold verifier", need, func(in *Ap2VerifyPcaBindingInput) { in.Decide = n1wStepUp })
	n1wRefused(t, "t = 1", need, func(in *Ap2VerifyPcaBindingInput) {
		in.Decide, in.Threshold = n1wStepUp, n1wHookT(1)
	})
	for _, tv := range []float64{2, 3} {
		res, err := n1wRun(t, func(in *Ap2VerifyPcaBindingInput) { in.Decide, in.Threshold = n1wStepUp, n1wHookT(tv) })
		if err != nil || !res.OK {
			t.Errorf("t = %v: %+v %v", tv, res, err)
		}
	}
}
