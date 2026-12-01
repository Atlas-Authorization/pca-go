package pca

import (
	"fmt"
	"math"
	"testing"
)

func TestP7xPaySpreadListLoneSurrogateBoundaries(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"\xed\xbf\xbf", []string{"\xed\xbf\xbf"}},
		{"\xed\xa0\x80", []string{"\xed\xa0\x80"}},
		{"\xed\x9f\xbf", []string{"\xed\x9f\xbf"}},
		{"\xed\xa0", []string{"�", "�"}},
		{"A\xa0\xa0", []string{"A", "�", "�"}},
		{"\xed\xa0\x80b\xed\xbf\xbfc", []string{"\xed\xa0\x80", "b", "\xed\xbf\xbf", "c"}},
	}
	for _, c := range cases {
		got, err := paySpreadList(c.in)
		if err != nil || len(got) != len(c.want) {
			t.Fatalf("%q: %q %v", c.in, got, err)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%q element %d: %q want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestP7xPaySortJSOrdersByString(t *testing.T) {
	xs := []any{"b", "c", "a"}
	paySortJS(xs)
	if fmt.Sprint(xs) != "[a b c]" {
		t.Errorf("%v", xs)
	}
}

func p7xPayOpts(extra map[string]any) map[string]any {
	o := map[string]any{"signerSecret": k12xSeed(), "counter": jsNumber(1), "now": jsNumber(1000), "aud": "x"}
	for k, v := range extra {
		o[k] = v
	}
	return o
}

func TestP7xChargeToPCActnChainAndRiskOfOddCaps(t *testing.T) {
	m := payKill2Mandate(t, nil)
	ch := n1wCharge(m, jsNumber(5))
	if res, err := ChargeToPCActn(m, ch, p7xPayOpts(map[string]any{"chain": nil})); err != nil || res["pcactn"] == nil {
		t.Fatalf("a null chain falls back to the mandate grant: %v %v", res, err)
	}
	// a cap that is not positive makes the claimed risk 1, whatever the amount
	for name, tc := range map[string]struct{ cap, amount any }{
		"negative cap": {jsNumber(-1), jsNumber(5)},
		"zero cap":     {jsNumber(0), jsNumber(0)},
	} {
		m2 := paySpreadObj(m)
		terms := paySpreadObj(m["terms"])
		terms["perTransactionCap"] = tc.cap
		m2["terms"] = terms
		res, err := ChargeToPCActn(m2, n1wCharge(m, tc.amount), p7xPayOpts(nil))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rc, _ := res["pcactn"].(map[string]any)["risk_claim"].(map[string]any)
		if fmt.Sprint(rc["r"]) != "1" {
			t.Errorf("%s: risk claim r = %v", name, rc["r"])
		}
	}
	m3 := paySpreadObj(m)
	m3["terms"] = nil
	_, err := ChargeToPCActn(m3, ch, p7xPayOpts(nil))
	n1wErrHas(t, "null terms", err, "reading 'perTransactionCap'")
}

func TestP7xBuildMandatePrincipalAndSaltChecks(t *testing.T) {
	_, err := BuildPaymentMandate(func() map[string]any {
		in := paySpreadObj(payKill2Base(t))
		in["principalSecret"] = "not bytes"
		return in
	}())
	n1wErrHas(t, "secret", err, "principalSecret must be a 32-byte Ed25519 seed")
	err = p7xBuild(t, map[string]any{"principalPublic": "AAAA"})
	n1wErrHas(t, "public", err, "principalPublic is not the public key of principalSecret")
	for name, s := range map[string]any{"number": jsNumber(5), "empty": ""} {
		n1wErrHas(t, "salt "+name, p7xBuild(t, map[string]any{"goalSalt": s}), "goalSalt must be a non-empty string")
	}
	m := payKill2Mandate(t, map[string]any{"goalSalt": "my-salt"})
	if m["goalSalt"] != "my-salt" {
		t.Errorf("a given goal salt is used: %v", m["goalSalt"])
	}
}

func TestP7xAuthorizeChargeEmptyDecision(t *testing.T) {
	m := payKill2Mandate(t, nil)
	_, err := AuthorizeCharge(m, n1wCharge(m, jsNumber(1)), m["grant"], func(map[string]any) (map[string]any, error) { return nil, nil })
	n1wErrHas(t, "nil decision", err, "the decider returned no decision")
}

func TestP7xRailLimitsReadErrorsAndOpenEndedPeriod(t *testing.T) {
	m := payKill2Mandate(t, map[string]any{"categories": []any{"5734"}})
	now := m["budget"].(map[string]any)["tau"]
	for name, mod := range map[string]func(map[string]any, map[string]any){
		"categories": func(terms, _ map[string]any) { terms["categories"] = jsNumber(5) },
		"merchants":  func(terms, _ map[string]any) { terms["merchants"] = jsNumber(5) },
		"traits":     func(_, opts map[string]any) { opts["actionTraits"] = jsNumber(5) },
	} {
		m2 := paySpreadObj(m)
		terms := paySpreadObj(m["terms"])
		opts := map[string]any{}
		mod(terms, opts)
		m2["terms"] = terms
		out, err := RailLimits(m2, now, opts)
		if err == nil || out != nil {
			t.Errorf("%s: %v %v", name, out, err)
		}
	}
	in := paySpreadObj(payKill2Base(t))
	delete(in, "periodMs")
	open, err := BuildPaymentMandate(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := open["terms"].(map[string]any)["periodEnd"]; has {
		t.Fatal("precondition: the mandate has no period end")
	}
	lim, err := RailLimits(open, open["budget"].(map[string]any)["tau"], map[string]any{"allowAnyCategory": true})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := lim["expiresAt"]; has {
		t.Errorf("no period end means no expiry: %v", lim["expiresAt"])
	}
}

func TestP7xPayMinMaxPropagateNaNFromEitherSide(t *testing.T) {
	for _, p := range [][2]float64{{math.NaN(), 1}, {1, math.NaN()}} {
		if !math.IsNaN(payMin(p[0], p[1])) || !math.IsNaN(payMax(p[0], p[1])) {
			t.Errorf("%v", p)
		}
	}
	if payMin(1, 2) != 1 || payMax(1, 2) != 2 {
		t.Error("finite operands")
	}
}
