package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// Mutation kills for optimistic_adjudication.go.

func l5gGrant() map[string]any {
	pol := map[string]any{
		"weights": map[string]any{"alpha": 0.5, "beta": 0.0, "gamma": 0.5, "delta": 0.0, "epsilon": 0.0, "zeta": 0.0},
		"theta1":  0.25, "theta2": 0.75, "kappa": 2.0, "lambda": 0.5, "rho": 0.125, "bMax": 3.0,
	}
	env := map[string]any{"type": "envelope", "goal_commit": "g", "agent_binding": map[string]any{}, "risk_policy": pol,
		"predicates": []any{map[string]any{"verb": "read", "resource": "*"}}, "caveats": []any{}}
	return map[string]any{"issuer": "root", "caveats": []any{env}}
}

// l5gSnap is an open-time snapshot (no grant): risk r = 0.5*sd + 0.5*bv under l5gGrant.
func l5gSnap(sd, bv float64, verb string) map[string]any {
	return map[string]any{
		"chainVerified": true, "now": 1000.0,
		"action": map[string]any{"action": map[string]any{"verb": verb, "resource": "r", "reversibility_class": "reversible"}},
		"risk":   map[string]any{"semanticDistance": sd, "reversibility": 1.0, "blastRadius": bv, "taint": 0.0, "confidence": 1.0, "age": 0.0},
		"budget": map[string]any{"B": 3.0, "tau": 0.0},
	}
}

func l5gPC(class string) (map[string]any, string) {
	pc := map[string]any{"action": map[string]any{"verb": "read", "reversibility_class": class}}
	d, err := PCActnDigest(pc)
	if err != nil {
		panic(err)
	}
	return pc, d
}

func l5gClaim(digest string, claimedR float64, class string) map[string]any {
	return map[string]any{"pcactn_digest": digest, "bond_ref": "B", "claimed_r": claimedR, "reversibility_class": class}
}

func TestL5gOptAdjConstAndErrText(t *testing.T) {
	if DefaultMinChallengeWindowMs != 30000 {
		t.Fatal("default min challenge window")
	}
	if got := oaErrText(errors.New("boom")); got != "boom" {
		t.Fatalf("error text %q", got)
	}
	if got := oaErrText(errors.New("")); got != "unknown" {
		t.Fatalf("empty error text %q", got)
	}
	if got := oaErrText("s"); got != "s" {
		t.Fatalf("string text %q", got)
	}
	if got := oaErrText(""); got != "unknown" {
		t.Fatalf("empty string text %q", got)
	}
}

func TestL5gVerifyClaimNaNServerNowUsesClock(t *testing.T) {
	signer, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := l5gPC("reversible")
	claim, err := OpenOptimistic(pc, OpenOptimisticOptions{BondRef: "B", ClaimedR: 0.5}, signer)
	if err != nil {
		t.Fatal(err)
	}
	res := VerifyClaim(claim, pc, signer.Public, math.NaN(), nil)
	if res["ok"] != true {
		t.Fatalf("a non-finite server time means the wall clock: %v", res)
	}
}

func TestL5gFileFraudProofKinds(t *testing.T) {
	grant := l5gGrant()
	pc, dig := l5gPC("reversible")

	// compliant: nothing to prove
	if p := FileFraudProof(l5gClaim(dig, 0.1, "reversible"), pc, grant, l5gSnap(0, 0, "read"), nil); p != nil {
		t.Fatalf("compliant claim: %v", p)
	}

	// risk understated (r = 0.2 against a claim of 0.1)
	snap := l5gSnap(0.4, 0, "read")
	snap["grant"] = map[string]any{"junk": true}
	p := FileFraudProof(l5gClaim(dig, 0.1, "reversible"), pc, grant, snap, nil)
	if p == nil || p["kind"] != "risk-understated" {
		t.Fatalf("understated: %v", p)
	}
	if p["reason"] != "claimed r=0.1 but real r=0.200" {
		t.Fatalf("reason %v", p["reason"])
	}
	if p["pcactn_digest"] != dig || p["bond_ref"] != "B" || p["claimed_r"] != 0.1 {
		t.Fatalf("claim members not carried: %v", p)
	}
	ev, _ := p["evidence"].(map[string]any)
	if _, has := ev["grant"]; has {
		t.Fatal("evidence must not carry the grant")
	}
	if _, has := ev["risk"]; !has {
		t.Fatal("evidence carries the rest of the snapshot")
	}
	if jsF(p["r_margin"]) != 1e-9 {
		t.Fatalf("r_margin %v", p["r_margin"])
	}
	dec, _ := p["decision"].(map[string]any)
	if dec["releaseGuardianShare"] != true || dec["optimisticAllowed"] != true || jsF(dec["r"]) != 0.2 {
		t.Fatalf("decision %v", dec)
	}

	// boundary: r == claimedR + margin is compliant; margin widens the allowance
	zero := 0.0
	if p := FileFraudProof(l5gClaim(dig, 0.2, "reversible"), pc, grant, snap, &zero); p != nil {
		t.Fatalf("r equal to the claim is not understated: %v", p)
	}
	wide := 0.1
	if p := FileFraudProof(l5gClaim(dig, 0.2, "reversible"), pc, grant, snap, &wide); p != nil {
		t.Fatalf("a margin is added to the claim: %v", p)
	}
	if p := FileFraudProof(l5gClaim(dig, 0.1, "reversible"), pc, grant, snap, &wide); p != nil && p["kind"] == "risk-understated" && jsF(p["r_margin"]) != 0.1 {
		t.Fatalf("margin %v", p["r_margin"])
	}

	// optimistic path not allowed at r = 0.6 (t = 2)
	p = FileFraudProof(l5gClaim(dig, 0.9, "reversible"), pc, grant, l5gSnap(1, 0.2, "read"), nil)
	if p == nil || p["kind"] != "optimistic-not-allowed" || p["reason"] != "optimistic path not allowed at real r=0.600 (t=2)" {
		t.Fatalf("optimistic-not-allowed: %v", p)
	}

	// policy denied
	p = FileFraudProof(l5gClaim(dig, 0.9, "reversible"), pc, grant, l5gSnap(0, 0, "write"), nil)
	if p == nil || p["kind"] != "policy-denied" {
		t.Fatalf("policy-denied: %v", p)
	}
	rs, _ := p["reason"].(string)
	if !strings.HasPrefix(rs, "Policy VM denied the action: ") || len(rs) == len("Policy VM denied the action: ") {
		t.Fatalf("policy-denied reason %q", rs)
	}

	// irreversible: the claim alone, and the PCActn alone
	p = FileFraudProof(l5gClaim(dig, 0.9, "irreversible"), pc, grant, l5gSnap(0, 0, "read"), nil)
	if p == nil || p["kind"] != "irreversible" || p["reason"] != "irreversible action took the optimistic path" {
		t.Fatalf("irreversible by claim: %v", p)
	}
	pc2, dig2 := l5gPC("irreversible")
	p = FileFraudProof(l5gClaim(dig2, 0.9, "reversible"), pc2, grant, l5gSnap(0, 0, "read"), nil)
	if p == nil || p["kind"] != "irreversible" {
		t.Fatalf("irreversible by pcactn: %v", p)
	}
}

func TestL5gVerifyFraudProofNullAndUndefinedDecision(t *testing.T) {
	grant := l5gGrant()
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "claimed_r": 0.1}
	snap := l5gSnap(0, 0, "read")
	proof := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "decision": nil}
	res := VerifyFraudProof(claim, proof, grant, snap)
	if res["fraudulent"] != false || res["reason"] != "fraud-proof verification error: Cannot read properties of null (reading 'releaseGuardianShare')" {
		t.Fatalf("null decision: %v", res)
	}
	delete(proof, "decision")
	res = VerifyFraudProof(claim, proof, grant, snap)
	if res["reason"] != "fraud-proof verification error: Cannot read properties of undefined (reading 'releaseGuardianShare')" {
		t.Fatalf("missing decision: %v", res)
	}
}

func TestL5gOaValText(t *testing.T) {
	for _, c := range []struct {
		v    oaVal
		want string
	}{
		{oaVal{nil, true}, "null"},
		{oaVal{nil, false}, "undefined"},
		{oaVal{"a\"b", true}, `"a\"b"`},
		{oaVal{true, true}, "true"},
		{oaVal{false, true}, "false"},
		{oaVal{math.NaN(), true}, "null"},
		{oaVal{math.Inf(1), true}, "null"},
		{oaVal{1.5, true}, "1.5"},
		{oaVal{[]any{1.0}, true}, "[1]"},
	} {
		if got := c.v.text(); got != c.want {
			t.Fatalf("text of %#v = %q, want %q", c.v, got, c.want)
		}
	}
	if got := oaString(oaVal{map[string]any{"a": 1.0}, true}); got != "[object Object]" {
		t.Fatalf("string of an object %q", got)
	}
}

func TestL5gOaSnapshotValueAndSubstitute(t *testing.T) {
	snap := map[string]any{
		"caveatContext": map[string]any{"reversibilityClass": "costly", "blastRadius": 0.5},
		"action":        map[string]any{"action": map[string]any{"reversibility_class": "reversible", "verb": "read"}, "subject": "s"},
		"risk":          map[string]any{"blastRadius": 0.1},
	}
	if v := oaSnapshotValue(snap, "reversibility_class"); !v.has || v.v != "costly" {
		t.Fatalf("the caveat context override wins: %v", v)
	}
	next := oaSubstitute(snap, "reversibility_class", oaVal{}, oaVal{"rate_limited", true})
	a, _ := next["action"].(map[string]any)
	in, _ := a["action"].(map[string]any)
	if a["subject"] != "s" || in["verb"] != "read" || in["reversibility_class"] != "rate_limited" {
		t.Fatalf("the rest of the action is kept: %v", a)
	}
	cc, _ := next["caveatContext"].(map[string]any)
	if cc["reversibilityClass"] != "rate_limited" {
		t.Fatalf("caveat override replaced: %v", cc)
	}
	// another input never touches the caveat blastRadius
	next = oaSubstitute(snap, "semanticDistance", oaVal{0.3, true}, oaVal{})
	cc, _ = next["caveatContext"].(map[string]any)
	if cc["blastRadius"] != 0.5 {
		t.Fatalf("blastRadius override only follows the blastRadius input: %v", cc)
	}
	next = oaSubstitute(snap, "blastRadius", oaVal{0.3, true}, oaVal{})
	cc, _ = next["caveatContext"].(map[string]any)
	if jsF(cc["blastRadius"]) != 0.3 {
		t.Fatalf("blastRadius replaced: %v", cc)
	}
}

func TestL5gAdjudicateDisputeNullClassFallsToValue(t *testing.T) {
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "claimed_r": 0.1}
	dispute := map[string]any{"input": "blastRadius", "pcactn_digest": "D", "bond_ref": "B"}
	oracle := func(input string, snap map[string]any) map[string]any {
		return map[string]any{"input": "blastRadius", "valid": true, "class": nil, "value": 0.9}
	}
	v := AdjudicateDispute(claim, dispute, l5gGrant(), l5gSnap(0, 0, "read"), oracle, nil)
	if v["outcome"] != "agent-fraud" || v["oracleValue"] != 0.9 {
		t.Fatalf("a null class falls back to the value: %v", v)
	}
}

func l5gGame() map[string]any {
	return map[string]any{"pcactn_digest": "D", "bond_ref": "B", "steps": []any{"blastRadius"},
		"defender":   []any{map[string]any{"value": 0.0}},
		"challenger": []any{map[string]any{"value": 1.0}}}
}

func l5gGameVerdict(t *testing.T, res map[string]any, reason, input string) {
	t.Helper()
	v, _ := res["verdict"].(map[string]any)
	if res["converged"] != false || res["contestedStep"] != jsNumber(-1) || res["rounds"] != jsNumber(0) {
		t.Fatalf("a failed game: %v", res)
	}
	if v["reason"] != reason || v["outcome"] != "indeterminate" || v["input"] != input {
		t.Fatalf("verdict %v, want reason %q input %q", v, reason, input)
	}
}

func TestL5gAdjudicateDisputeGame(t *testing.T) {
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "claimed_r": 0.1}
	grant, snap := l5gGrant(), l5gSnap(0, 0, "read")
	oracle := func(input string, s map[string]any) map[string]any {
		return map[string]any{"input": "blastRadius", "valid": true, "value": 0.9}
	}
	run := func(g any) map[string]any { return AdjudicateDisputeGame(claim, g, grant, snap, oracle, nil) }

	// a one-step game is a real game
	res := run(l5gGame())
	if res["converged"] != true || res["contestedStep"] != jsNumber(0) || res["contestedInput"] != "blastRadius" || res["rounds"] != jsNumber(0) {
		t.Fatalf("one-step game: %v", res)
	}
	if v, _ := res["verdict"].(map[string]any); v["outcome"] != "agent-fraud" {
		t.Fatalf("verdict %v", v)
	}

	l5gGameVerdict(t, run(nil), "malformed dispute game", "reversibility_class")
	g := l5gGame()
	g["bond_ref"] = "X"
	l5gGameVerdict(t, run(g), "dispute game names a different bond than the claim", "blastRadius")
	g = l5gGame()
	g["steps"] = []any{}
	l5gGameVerdict(t, run(g), "dispute game has no steps", "reversibility_class")

	// the party traces must have exactly one assertion per step, whichever side is wrong
	const cover = "party assertions do not cover every step"
	g = l5gGame()
	g["defender"] = []any{map[string]any{"value": 0.0}, map[string]any{"value": 0.0}}
	l5gGameVerdict(t, run(g), cover, "blastRadius")
	g = l5gGame()
	g["challenger"] = []any{map[string]any{"value": 1.0}, map[string]any{"value": 1.0}}
	l5gGameVerdict(t, run(g), cover, "blastRadius")
	g = l5gGame()
	g["defender"] = "x"
	l5gGameVerdict(t, run(g), cover, "blastRadius")
	g = l5gGame()
	g["challenger"] = "x"
	l5gGameVerdict(t, run(g), cover, "blastRadius")

	// an internal panic is recovered and fails closed
	g = l5gGame()
	g["steps"] = []any{"reversibility_class"}
	g["defender"] = []any{map[string]any{}}
	g["challenger"] = []any{map[string]any{}}
	l5gGameVerdict(t, run(g), "dispute game adjudication error (fail closed): oracle reversibility_class resolution carries no class", "reversibility_class")
}
