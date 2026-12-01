package pca

import (
	"bytes"
	"net/http"
	"reflect"
	"testing"
)

// p4xFixtureGrant resolves the grant a fixture's request names.
func p4xFixtureGrant(t *testing.T, fx string) map[string]any {
	t.Helper()
	f, err := newAcceptanceFixture(fx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := f.request("payments.send", 50, "/payments", 50)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b64.DecodeString(req.Headers[PCAHeader])
	if err != nil {
		t.Fatal(err)
	}
	pv, err := StrictParse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := pv.(map[string]any)["grant_ref"].(string)
	grant, err := f.options(nil).ResolveGrant(ref)
	if err != nil || grant == nil {
		t.Fatalf("grant %q: %v", ref, err)
	}
	return grant
}

func TestP4xAcceptanceFixtureRiskPolicyAndPredicates(t *testing.T) {
	env := ReadEnvelope(p4xFixtureGrant(t, "predicate"))
	rp, _ := env["risk_policy"].(map[string]any)
	if rp == nil {
		t.Fatalf("precondition: the envelope carries the risk policy: %v", env)
	}
	for k, want := range map[string]float64{"theta1": 1, "theta2": 1, "kappa": 100, "lambda": 0, "rho": 0.5, "bMax": 1_000_000} {
		if got, ok := jsNum(rp[k]); !ok || got != want {
			t.Errorf("%s = %v, want %v", k, rp[k], want)
		}
	}
	w, _ := rp["weights"].(map[string]any)
	for k, want := range map[string]float64{"alpha": 0, "beta": 0, "gamma": 1, "delta": 0, "epsilon": 0, "zeta": 0} {
		if got, ok := jsNum(w[k]); !ok || got != want {
			t.Errorf("weights.%s = %v, want %v", k, w[k], want)
		}
	}
	// only the predicate and escalate fixtures carry the per-call amount predicate; the max_spend fixture is limited by its caveat
	if preds, ok := ReadEnvelope(p4xFixtureGrant(t, "max_spend"))["predicates"].([]any); ok && len(preds) > 0 {
		if where, _ := preds[0].(map[string]any)["where"].([]any); len(where) != 0 {
			t.Errorf("max_spend fixture has a where clause: %v", where)
		}
	}
}

func TestP4xAcceptanceRiskCallbackFixedMembers(t *testing.T) {
	f, err := newAcceptanceFixture("predicate")
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.options(nil).Authorize.Risk(&Operation{Params: map[string]any{"amount": jsNumber(10)}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["reversibility"] != jsNumber(0) || out["age"] != jsNumber(0) {
		t.Errorf("reversibility %v age %v", out["reversibility"], out["age"])
	}
}

func TestP4xAcceptanceTestAgentGivenPermissions(t *testing.T) {
	a, err := TestAgent(TestAgentOverrides{Permissions: map[string]any{"acme": []any{"ping"}}})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := MakePCActn(a, "ping", "acme", map[string]any{"n": jsNumber(1)}, nil, 0)
	if err != nil {
		t.Fatalf("a given permission set replaces the default: %v", err)
	}
	if _, err := ExpectVerifies(p, FakeVerifyOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestP4xAcceptanceRecorderKeyIsTheFixedSeed(t *testing.T) {
	got, err := acceptanceRecorder()
	if err != nil {
		t.Fatal(err)
	}
	key, err := KeyPairFromSeed(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	want, err := NewProvenanceRecorder(ProvenanceRecorderOptions{Mediator: "adapter-acceptance", Kid: "k1", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Pin, want.Pin) {
		t.Errorf("pin %v want %v", got.Pin, want.Pin)
	}
}

func TestP4xAcceptanceWithOperationLeavesAuthorizeLessOptionsAlone(t *testing.T) {
	o := WithAcceptanceOperation(RequirePCAOptions{Audience: "x"})
	if o.Authorize != nil || o.Audience != "x" {
		t.Errorf("%+v", o)
	}
	f, err := newAcceptanceFixture("predicate")
	if err != nil {
		t.Fatal(err)
	}
	if WithAcceptanceOperation(f.options(nil)).Authorize.Operation == nil {
		t.Error("the route table is installed on an authorize-mode guard")
	}
}

func TestP4xAcceptanceSignatureOnlyHandlerHasNoAuthorization(t *testing.T) {
	f, err := newAcceptanceFixture("predicate")
	if err != nil {
		t.Fatal(err)
	}
	opts := f.options(func(o *RequirePCAOptions) {
		o.Authorize = nil
		o.SignatureOnly = true
		o.InsecureSkipPlanRootCheck = true
	})
	req, err := f.request("payments.send", 50, "/payments", 50)
	if err != nil {
		t.Fatal(err)
	}
	obs := NetHTTPAcceptanceHarness(opts)(req)
	if obs.Operation != nil || obs.HandlerRan != (obs.Status == http.StatusOK) {
		t.Errorf("%+v", obs)
	}
}

// A guard that reports a mismatching operation on every request is bound nowhere: only valid_first (which expects a bound
// operation) may differ from the matrix.
func TestP4xAcceptanceBoundNeedsTheOperationToMatch(t *testing.T) {
	got, err := RunAdapterAcceptance(func(opts RequirePCAOptions) func(AcceptanceRequest) AcceptanceObservation {
		inner := NetHTTPAcceptanceHarness(opts)
		return func(req AcceptanceRequest) AcceptanceObservation {
			obs := inner(req)
			obs.Operation = &AuthorizedOperation{Verb: "other.verb", Resource: "payments"}
			return obs
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad := AcceptanceDiff(got); !reflect.DeepEqual(bad, []string{"valid_first"}) {
		t.Errorf("got %v", bad)
	}
}
