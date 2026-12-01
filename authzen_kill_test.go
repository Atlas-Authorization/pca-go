package pca

import (
	"errors"
	"testing"
)

func azKillReq() map[string]any {
	return map[string]any{
		"subject":  map[string]any{"type": "user", "id": "u1"},
		"action":   map[string]any{"name": "read"},
		"resource": map[string]any{"type": "doc", "id": "d1"},
	}
}

func azKillAdminReason(t *testing.T, out map[string]any) string {
	t.Helper()
	ctx, _ := out["context"].(map[string]any)
	adm, _ := ctx["reason_admin"].(map[string]any)
	s, _ := adm["reason"].(string)
	return s
}

// azKillPermitPdp permits every request statically (no proof required, the policy admits everything).
func azKillPermitPdp() *AuthzenPdp {
	no := false
	return NewAuthzenPdp(AuthzenConfig{
		Resolve:        func(req map[string]any) (*AuthzenContext, error) { return &AuthzenContext{Policy: map[string]any{}}, nil },
		RequireProof:   &no,
		AdmitsConcrete: func(policy any, action any) (bool, error) { return true, nil },
	})
}

func TestAuthzenKillDirectHelpers(t *testing.T) {
	if got := azErrText(""); got != "unknown" {
		t.Fatalf("empty error text: %q", got)
	}
	if got := azErrText(errors.New("")); got != "unknown" {
		t.Fatalf("empty error: %q", got)
	}
	if s, ok := azPickReversibility(map[string]any{}); s != "" || ok {
		t.Fatalf("no reversibility: %q %v", s, ok)
	}
	d := azDeny("why", "abc", 0)["context"].(map[string]any)
	if d["id"] != "abc" {
		t.Fatalf("a deny with an id carries it: %v", d)
	}
	if _, has := azDeny("why", "", 0)["context"].(map[string]any)["id"]; has {
		t.Fatal("a deny without an id has no id member")
	}
}

func TestAuthzenKillMergeNeedsAllThreeMembers(t *testing.T) {
	good := azKillReq()
	if azMergeEvaluation(good, map[string]any{}) == nil {
		t.Fatal("the defaults alone are a complete evaluation")
	}
	for _, k := range []string{"subject", "action", "resource"} {
		if got := azMergeEvaluation(good, map[string]any{k: "bad"}); got != nil {
			t.Fatalf("an invalid %s must make the item incomplete: %v", k, got)
		}
	}
}

func TestAuthzenKillUnconfiguredPdpFailsClosedWithItsOwnReason(t *testing.T) {
	out := NewAuthzenPdp(AuthzenConfig{}).Evaluate(azKillReq())
	want := "evaluation error (fail closed): authzen: config.resolve is not provided (fail closed)"
	if out["decision"] != false || azKillAdminReason(t, out) != want {
		t.Fatalf("got %v", out)
	}
}

func TestAuthzenKillEnforceAttestationFailsClosed(t *testing.T) {
	digest, err := ParamsDigest(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	req := azKillReq()
	req["context"] = map[string]any{AuthzenActionKey: `{"action":{"verb":"read","resource":"doc:d1","params_digest":"` + digest + `"}}`}
	pdp := NewAuthzenPdp(AuthzenConfig{
		Resolve: func(r map[string]any) (*AuthzenContext, error) {
			return &AuthzenContext{Enforce: &AuthzenEnforce{Attestation: true}}, nil
		},
		Authorizer: func(in map[string]any) (AuthzenAuthorizerResult, error) {
			return AuthzenAuthorizerResult{Allow: true}, nil
		},
	})
	out := pdp.Evaluate(req)
	want := "evaluation error (fail closed): authzen: enforce.attestation is not supported by this verifier (fail closed)"
	if out["decision"] != false || azKillAdminReason(t, out) != want {
		t.Fatalf("got %v", out)
	}
}

func TestAuthzenKillEvaluationsSemanticsAndLimit(t *testing.T) {
	pdp := azKillPermitPdp()
	two := func(opts map[string]any) []any {
		req := azKillReq()
		req["evaluations"] = []any{map[string]any{}, map[string]any{}}
		if opts != nil {
			req["options"] = opts
		}
		res, err := pdp.Evaluations(req)
		if err != nil {
			t.Fatal(err)
		}
		return res["evaluations"].([]any)
	}
	if got := two(nil); len(got) != 2 || got[0].(map[string]any)["decision"] != true {
		t.Fatalf("execute_all runs every item: %v", got)
	}
	if got := two(map[string]any{"evaluations_semantic": "permit_on_first_permit"}); len(got) != 1 {
		t.Fatalf("permit_on_first_permit stops at the first permit: %v", got)
	}

	boxcar := func(n int) []any {
		req := azKillReq()
		items := make([]any, n)
		for i := range items {
			items[i] = map[string]any{}
		}
		req["evaluations"] = items
		res, err := pdp.Evaluations(req)
		if err != nil {
			t.Fatal(err)
		}
		return res["evaluations"].([]any)
	}
	at := boxcar(AuthzenDefaultMaxEvaluations)
	if len(at) != 100 || at[99].(map[string]any)["decision"] != true {
		t.Fatalf("a boxcar of exactly 100 is accepted")
	}
	over := boxcar(101)
	if over[0].(map[string]any)["decision"] != false || azKillAdminReason(t, over[0].(map[string]any)) != "too many evaluations (limit 100)" {
		t.Fatalf("a boxcar of 101 is refused: %v", over[0])
	}
}

func TestAuthzenKillToolOmitsAbsentMembers(t *testing.T) {
	var seen map[string]any
	pdp := NewAuthzenPdp(AuthzenConfig{Resolve: func(req map[string]any) (*AuthzenContext, error) {
		seen = req
		return nil, nil
	}})
	subj := map[string]any{"type": "user", "id": "u1"}
	pdp.EvaluateTool(map[string]any{"subject": subj, "tool": map[string]any{"name": "t1"}})
	if _, has := seen["action"].(map[string]any)["properties"]; has {
		t.Fatal("a tool call without arguments maps to an action without properties")
	}
	if _, has := seen["context"]; has {
		t.Fatal("a tool call without context maps to a request without context")
	}
	pdp.EvaluateTool(map[string]any{"subject": subj, "context": map[string]any{"k": "v"}, "tool": map[string]any{"name": "t1", "arguments": map[string]any{"a": "b"}}})
	if seen["action"].(map[string]any)["properties"].(map[string]any)["a"] != "b" || seen["context"].(map[string]any)["k"] != "v" {
		t.Fatalf("present members are carried: %v", seen)
	}
}

func TestAuthzenKillSearchFailClosed(t *testing.T) {
	ok := map[string]any{"results": []any{}}
	errBoom := errors.New("boom")
	h := AuthzenSearchHandler(AuthzenSearchProvider{
		SearchSubject:  func(req map[string]any) (any, error) { return ok, errBoom },
		SearchResource: func(req map[string]any) (any, error) { return ok, errBoom },
		SearchAction:   func(req map[string]any) (any, error) { return ok, errBoom },
	})
	user := map[string]any{"type": "user", "id": "u1"}
	doc := map[string]any{"type": "doc", "id": "d1"}
	bodies := map[string]map[string]any{
		AuthzenSearchSubjectPath:  {"subject": map[string]any{"type": "user"}, "action": map[string]any{"name": "read"}, "resource": doc},
		AuthzenSearchResourcePath: {"subject": user, "action": map[string]any{"name": "read"}, "resource": map[string]any{"type": "doc"}},
		AuthzenSearchActionPath:   {"subject": user, "resource": doc},
	}
	for path, body := range bodies {
		if out := h(map[string]any{"path": path, "body": body}); out["status"] != 500 {
			t.Fatalf("%s: a provider error is a 500 even beside results: %v", path, out)
		}
	}
	h2 := AuthzenSearchHandler(AuthzenSearchProvider{SearchAction: func(req map[string]any) (any, error) {
		return map[string]any{"results": []any{}, "page": "not-an-object"}, nil
	}})
	if out := h2(map[string]any{"path": AuthzenSearchActionPath, "body": bodies[AuthzenSearchActionPath]}); out["status"] != 500 {
		t.Fatalf("a non-object page is a 500: %v", out)
	}
}
