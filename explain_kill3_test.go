package pca

import (
	"strings"
	"testing"
)

func TestP6xReasonTailOfAnotherCheckIsEmpty(t *testing.T) {
	if got, ok := xpReasonTail("wire", map[string]any{"reason": "validity: expired"}); got != "" || ok {
		t.Fatalf("another check's reason: %q %v", got, ok)
	}
	if got, ok := xpReasonTail("wire", map[string]any{"reason": 5.0}); got != "" || ok {
		t.Fatalf("a non-string reason: %q %v", got, ok)
	}
	if got, ok := xpReasonTail("wire", map[string]any{"reason": "wire: bad"}); got != "bad" || !ok {
		t.Fatalf("its own reason: %q %v", got, ok)
	}
}

func TestP6xValidityPinpointAtExactlyTheMaximumLifetime(t *testing.T) {
	p := map[string]any{"iat": 0.0, "exp": float64(MaxLifetimeMs)}
	got := xpValidityPinpoint(p, xpUndef)
	if got.detail != "validity window invalid" {
		t.Fatalf("a lifetime equal to the maximum is not too long: %q", got.detail)
	}
	p["exp"] = float64(MaxLifetimeMs) + 1
	if got := xpValidityPinpoint(p, xpUndef); !strings.Contains(got.detail, "exceeds the") {
		t.Fatalf("one over is too long: %q", got.detail)
	}
}

func TestP6xLeafSigPinpointOfASingleHopChain(t *testing.T) {
	p := map[string]any{"cap_chain": []any{map[string]any{"holder": "holder-key"}}}
	got := xpLeafSigPinpoint(p)
	if !strings.HasPrefix(got.detail, "leaf hop #0 signature (holder holder-key") || !got.hasHop || got.hop != 0 {
		t.Fatalf("%+v", got)
	}
	if empty := xpLeafSigPinpoint(map[string]any{"cap_chain": []any{}}); !strings.HasPrefix(empty.detail, "no leaf capability") || empty.hasHop {
		t.Fatalf("%+v", empty)
	}
}

func TestP6xPassDetailOfASingleHopChainNamesItsRoot(t *testing.T) {
	p := map[string]any{"cap_chain": []any{map[string]any{"issuer": "root-issuer"}}}
	if got := xpPassDetail("cap_chain", p); got != "1-hop chain verifies; root issuer root-issuer" {
		t.Fatalf("got %q", got)
	}
}

func TestP6xEvalCaveatWithoutParamsStillSeesAnEmptyArgumentObject(t *testing.T) {
	cv := g14tsCaveat(t, "t", map[string]any{"props": map[string]any{}})
	ctx := map[string]any{"action": map[string]any{"verb": "t"}}
	if !xpEvalCaveat(cv, map[string]any{}, ctx) {
		t.Fatal("an action without params is evaluated with no arguments, not refused as a malformed call")
	}
}

func p6xDecision(reason string) map[string]any {
	return map[string]any{"admit": false, "needStepUp": true, "releaseGuardianShare": false,
		"requiredThreshold": map[string]any{"t": xpInt(3), "proof": "human", "optimisticAllowed": false},
		"budget":            map[string]any{"B": xpInt(0), "tau": xpInt(0), "asOf": xpInt(0)}, "reasons": []any{reason}}
}

func TestP6xExplainDecisionCleansTheDecisiveReason(t *testing.T) {
	res, err := ExplainDecision(nil, p6xDecision("predicate not met token=sekret123"), map[string]any{"envelope": nil})
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := res["decisive"].(map[string]any)
	if dec == nil || dec["reason"] != "predicate not met token=[redacted]" {
		t.Fatalf("decisive %v", dec)
	}
}

func TestP6xExplainDecisionDelegatedCaveatsStartAfterTheRootsOwn(t *testing.T) {
	ctx := map[string]any{"chain": []any{nil, map[string]any{"caveats": []any{
		map[string]any{"type": "rate", "max": 1.0, "per_secs": 2.0}, map[string]any{"type": "expires", "at": 5.0}}}}}
	res, err := ExplainDecision(nil, p6xDecision("policy"), map[string]any{"envelope": nil, "context": ctx})
	if err != nil {
		t.Fatal(err)
	}
	cavs, _ := res["caveats"].([]any)
	if len(cavs) != 2 {
		t.Fatalf("a hop whose predecessor is absent contributes all its caveats as delegated: %v", cavs)
	}
}

func p6xExplainText(t *testing.T, e map[string]any) string {
	t.Helper()
	s, err := ExplainDecisionText(e)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func p6xExplanation(caveats []any, decisive any) map[string]any {
	e := map[string]any{"verdict": "deny", "disposition": "denied", "summary": "s", "grant": map[string]any{"granted": false},
		"caveats": caveats, "risk": map[string]any{"band": "b", "proof": "p", "optimisticAllowed": false},
		"admission": map[string]any{"path": "x", "budget": map[string]any{"B": xpInt(1)}}}
	if decisive != nil {
		e["decisive"] = decisive
	}
	return e
}

func TestP6xDecisionTextPrintsAFixOnlyForAnUnsatisfiedCaveatWithARemedy(t *testing.T) {
	held := map[string]any{"type": "t", "satisfied": true, "detail": "held one", "remedy": "NOT-SHOWN"}
	bare := map[string]any{"type": "t", "satisfied": false, "detail": "bare one"}
	out := p6xExplainText(t, p6xExplanation([]any{held, bare}, nil))
	if strings.Contains(out, "fix:") || strings.Contains(out, "NOT-SHOWN") {
		t.Fatalf("no fix line expected:\n%s", out)
	}
	failed := map[string]any{"type": "t", "satisfied": false, "detail": "failed one", "remedy": "DO-THIS"}
	if out := p6xExplainText(t, p6xExplanation([]any{failed}, nil)); !strings.Contains(out, "↳ fix: DO-THIS") {
		t.Fatalf("a failed caveat shows its remedy:\n%s", out)
	}
}

func TestP6xDecisionTextDecisiveWithoutARemedyHasNoFixLine(t *testing.T) {
	out := p6xExplainText(t, p6xExplanation([]any{}, map[string]any{"reason": "because"}))
	if !strings.Contains(out, "◀ DECISIVE: because") || strings.Contains(out, "fix:") {
		t.Fatalf("%s", out)
	}
	out = p6xExplainText(t, p6xExplanation([]any{}, map[string]any{"reason": "because", "remedy": "FIXIT"}))
	if !strings.Contains(out, "↳ fix: FIXIT") {
		t.Fatalf("%s", out)
	}
}
