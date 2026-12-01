package pca

import "testing"

// The Risk callback of the fixture prices a call at amount / 100, capped at one, with full confidence.
func TestN2zAcceptanceRiskCallback(t *testing.T) {
	f, err := newAcceptanceFixture("predicate")
	if err != nil {
		t.Fatal(err)
	}
	risk := f.options(nil).Authorize.Risk
	for _, c := range []struct {
		amount float64
		blast  float64
	}{{50, 0.5}, {100, 1}, {400, 1}, {0, 0}} {
		out, err := risk(&Operation{Params: map[string]any{"amount": jsNumber(c.amount)}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out["blastRadius"] != jsNumber(c.blast) {
			t.Fatalf("amount %v: blastRadius %v want %v", c.amount, out["blastRadius"], c.blast)
		}
		if out["confidence"] != jsNumber(1) || out["semanticDistance"] != jsNumber(0) || out["taint"] != jsNumber(0) {
			t.Fatalf("amount %v: %v", c.amount, out)
		}
	}
}

// The matrix sends each scenario with the amounts, path and headers the contract names.
func TestN2zAcceptanceMatrixRequests(t *testing.T) {
	var reqs []AcceptanceRequest
	_, err := RunAdapterAcceptance(func(opts RequirePCAOptions) func(AcceptanceRequest) AcceptanceObservation {
		inner := NetHTTPAcceptanceHarness(opts)
		return func(req AcceptanceRequest) AcceptanceObservation {
			reqs = append(reqs, req)
			return inner(req)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		signed, sent float64
		path         string
	}{
		{400, 400, "/payments"}, {400, 400, "/payments"}, {50, 400, "/payments"}, {50, 50, "/refunds"}, {70, 70, "/payments"},
		{50, 50, "/payments"}, {50, 50, "/payments"}, {50, 50, "/payments"}, {50, 50, "/payments"},
	}
	if len(reqs) != len(want) {
		t.Fatalf("%d requests, want %d", len(reqs), len(want))
	}
	for i, w := range want {
		r := reqs[i]
		if r.Path != w.path || r.Body["amount"] != jsNumber(w.sent) || r.Headers["content-type"] != "application/json" {
			t.Fatalf("request %d: %+v", i, r)
		}
		text, err := b64.DecodeString(r.Headers[PCAHeader])
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		pv, err := StrictParse(string(text))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		node := ixM(ixL(ixM(pv)["plan"])[0])
		digest, err := ParamsDigest(map[string]any{"payee": "acme", "amount": jsNumber(w.signed)})
		if err != nil || node["params_digest"] != digest {
			t.Fatalf("request %d: the signed amount is not %v", i, w.signed)
		}
	}
}
