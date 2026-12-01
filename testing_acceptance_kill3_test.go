package pca

import (
	"encoding/json"
	"testing"
)

// k1xDigests collects every params_digest in a decoded proof.
func k1xDigests(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if s, ok := x.(string); ok && k == "params_digest" {
				*out = append(*out, s)
				continue
			}
			k1xDigests(x, out)
		}
	case []any:
		for _, x := range t {
			k1xDigests(x, out)
		}
	}
}

// Each scenario signs one amount and sends another; the matrix is only meaningful with exactly these numbers.
func TestK1xAcceptanceScenarioAmounts(t *testing.T) {
	signed := []float64{400, 400, 50, 50, 70, 50, 50, 50, 50}
	sent := []float64{400, 400, 400, 50, 70, 50, 50, 50, 50}
	call := 0
	_, err := RunAdapterAcceptance(func(opts RequirePCAOptions) func(AcceptanceRequest) AcceptanceObservation {
		inner := NetHTTPAcceptanceHarness(opts)
		return func(req AcceptanceRequest) AcceptanceObservation {
			i := call
			call++
			if i >= len(signed) {
				t.Errorf("unexpected extra call %d", i)
				return inner(req)
			}
			if got, _ := jsNum(req.Body["amount"]); got != sent[i] {
				t.Errorf("call %d sends %v, want %v", i, got, sent[i])
			}
			raw, derr := b64.DecodeString(req.Headers[PCAHeader])
			if derr != nil {
				t.Errorf("call %d: %v", i, derr)
				return inner(req)
			}
			var proof any
			if jerr := json.Unmarshal(raw, &proof); jerr != nil {
				t.Errorf("call %d: %v", i, jerr)
				return inner(req)
			}
			want, perr := ParamsDigest(map[string]any{"payee": "acme", "amount": jsNumber(signed[i])})
			if perr != nil {
				t.Fatal(perr)
			}
			var got []string
			k1xDigests(proof, &got)
			found := false
			for _, d := range got {
				found = found || d == want
			}
			if !found {
				t.Errorf("call %d does not sign amount %v: %v", i, signed[i], got)
			}
			return inner(req)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if call != len(signed) {
		t.Fatalf("%d calls", call)
	}
}

// The root max_spend caveat is exactly 100.
func TestK1xAcceptanceMaxSpendCapIsOneHundred(t *testing.T) {
	if o := tackRun(t, "max_spend", "payments.send", 99.5, "/payments", 99.5); o.Status != 200 || !o.HandlerRan {
		t.Errorf("just under the cap: %+v", o)
	}
	if o := tackRun(t, "max_spend", "payments.send", 100.5, "/payments", 100.5); o.Status == 200 || o.HandlerRan {
		t.Errorf("just over the cap: %+v", o)
	}
}
