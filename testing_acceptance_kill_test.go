package pca

import (
	"math"
	"reflect"
	"sort"
	"testing"
)

func tackRun(t *testing.T, fx string, verb string, signed float64, path string, sent float64) AcceptanceObservation {
	t.Helper()
	f, err := newAcceptanceFixture(fx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := f.request(verb, signed, path, sent)
	if err != nil {
		t.Fatal(err)
	}
	return NetHTTPAcceptanceHarness(f.options(nil))(req)
}

func TestTestingAcceptanceKillAgentDefaults(t *testing.T) {
	a, err := TestAgent(TestAgentOverrides{Goal: "payroll"})
	if err != nil {
		t.Fatal(err)
	}
	want, err := GoalCommitOf("payroll", a.GoalSalt)
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadEnvelope(a.Grant)["goal_commit"]; got != want {
		t.Errorf("a given goal is used, not the default: %v vs %v", got, want)
	}
	if len(a.Policy.Limits) == 0 {
		t.Error("the default limits apply")
	}
	none, err := TestAgent(TestAgentOverrides{Limits: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(none.Policy.Limits) != 0 {
		t.Errorf("an empty non-nil map means no limits: %v", none.Policy.Limits)
	}
}

func TestTestingAcceptanceKillOperationOf(t *testing.T) {
	if op, err := acceptanceOperationOf("POST", "/payments", []byte("{")); op != nil || err != nil {
		t.Errorf("an unparseable body has no operation: %v %v", op, err)
	}
	if op, err := acceptanceOperationOf("POST", "/nowhere", nil); op != nil || err != nil {
		t.Errorf("an unknown route has no operation: %v %v", op, err)
	}
	if op, err := acceptanceOperationOf("POST", "/payments", []byte(`{"amount":5}`)); err != nil || op == nil || op.Verb != "payments.send" {
		t.Errorf("a known route: %v %v", op, err)
	}
}

func TestTestingAcceptanceKillHarnessRefusesUnencodableBody(t *testing.T) {
	f, err := newAcceptanceFixture("predicate")
	if err != nil {
		t.Fatal(err)
	}
	obs := NetHTTPAcceptanceHarness(f.options(nil))(AcceptanceRequest{Path: "/payments", Body: map[string]any{"a": math.NaN()}})
	if obs.Status != 400 || obs.HandlerRan {
		t.Errorf("%+v", obs)
	}
}

func TestTestingAcceptanceKillRequestNeedsEncodableParams(t *testing.T) {
	f, err := newAcceptanceFixture("predicate")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.request("payments.send", math.NaN(), "/payments", 1); err == nil {
		t.Error("an amount that cannot be digested is an error, not an empty digest")
	}
}

func TestTestingAcceptanceKillLimits(t *testing.T) {
	if o := tackRun(t, "predicate", "payments.send", 99.5, "/payments", 99.5); o.Status != 200 || !o.HandlerRan {
		t.Errorf("below the predicate limit: %+v", o)
	}
	if o := tackRun(t, "predicate", "payments.send", 100.5, "/payments", 100.5); o.Status == 200 || o.HandlerRan {
		t.Errorf("above the predicate limit: %+v", o)
	}
	if o := tackRun(t, "escalate", "payments.send", 50, "/payments", 50); o.Status != 200 || !o.HandlerRan {
		t.Errorf("at the escalation threshold: %+v", o)
	}
	if o := tackRun(t, "escalate", "payments.send", 51, "/payments", 51); o.Status == 200 || o.HandlerRan {
		t.Errorf("just above the escalation threshold: %+v", o)
	}
	if o := tackRun(t, "max_spend", "payments.send", 50, "/payments", 50); o.Status != 200 || !o.HandlerRan {
		t.Errorf("a payment under the root max_spend caveat: %+v", o)
	}
}

// a faulty adapter that routes every path to the payments operation is caught by other_operation
func TestTestingAcceptanceKillCatchesWrongRouting(t *testing.T) {
	got, err := RunAdapterAcceptance(func(opts RequirePCAOptions) func(AcceptanceRequest) AcceptanceObservation {
		inner := NetHTTPAcceptanceHarness(opts)
		return func(req AcceptanceRequest) AcceptanceObservation { req.Path = "/payments"; return inner(req) }
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad := AcceptanceDiff(got); !tackHas(bad, "other_operation") {
		t.Errorf("a proof for payments.send accepted at /refunds must be reported: %v", bad)
	}
}

// a faulty adapter that treats a missing revocation check as "not revoked" is caught by missing_revocation
func TestTestingAcceptanceKillCatchesMissingRevocationAllowed(t *testing.T) {
	got, err := RunAdapterAcceptance(func(opts RequirePCAOptions) func(AcceptanceRequest) AcceptanceObservation {
		if opts.Authorize != nil && opts.Authorize.IsRevoked == nil {
			a := *opts.Authorize
			a.IsRevoked = func(_, _ map[string]any) (bool, error) { return false, nil }
			opts.Authorize = &a
		}
		return NetHTTPAcceptanceHarness(opts)
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad := AcceptanceDiff(got); !tackHas(bad, "missing_revocation") {
		t.Errorf("an adapter that allows without a revocation check must be reported: %v", bad)
	}
}

func TestTestingAcceptanceKillDiff(t *testing.T) {
	match := map[string]AcceptanceOutcome{}
	for name, want := range AdapterAcceptanceExpected() {
		w := want.(map[string]any)
		match[name] = AcceptanceOutcome{Status: w["status"].(int), HandlerRan: w["handlerRan"].(bool), Bound: w["bound"].(bool)}
	}
	if bad := AcceptanceDiff(match); len(bad) != 0 {
		t.Fatalf("the expected matrix matches itself: %v", bad)
	}
	for name := range match {
		for _, mut := range []func(o AcceptanceOutcome) AcceptanceOutcome{
			func(o AcceptanceOutcome) AcceptanceOutcome { o.Status++; return o },
			func(o AcceptanceOutcome) AcceptanceOutcome { o.HandlerRan = !o.HandlerRan; return o },
			func(o AcceptanceOutcome) AcceptanceOutcome { o.Bound = !o.Bound; return o },
		} {
			c := map[string]AcceptanceOutcome{}
			for k, v := range match {
				c[k] = v
			}
			c[name] = mut(c[name])
			if bad := AcceptanceDiff(c); !reflect.DeepEqual(bad, []string{name}) {
				t.Errorf("%s: %v", name, bad)
			}
		}
	}
	missing := map[string]AcceptanceOutcome{}
	bad := AcceptanceDiff(missing)
	sort.Strings(bad)
	if len(bad) != len(AdapterAcceptanceExpected()) {
		t.Errorf("every absent scenario is reported: %v", bad)
	}
	extra := map[string]AcceptanceOutcome{"zzz": {}}
	for k, v := range match {
		extra[k] = v
	}
	if bad := AcceptanceDiff(extra); !reflect.DeepEqual(bad, []string{"zzz"}) {
		t.Errorf("a scenario the matrix does not know is reported: %v", bad)
	}
}

func tackHas(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
