package pca

import "testing"

// SignPassport refuses a suite alg it does not know before signing anything.
func TestP6xSignPassportUnknownAlg(t *testing.T) {
	issuer := killFixKey("p6x-issuer")
	pp, err := IssuePassport(map[string]any{"model_id": "m", "operator": "o", "hardware_rooted": false, "issued_at": 1_800_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignPassport(pp, issuer, "sub", 0, 0, 1_800_000_100_000, nil, &SuiteOpts{Alg: "nope"})
	if err == nil || out != nil || err.Error() != "SignPassport: unknown signature alg 'nope'" {
		t.Fatalf("%v %v", out, err)
	}
}

// BuildPCActn: an explicit IatAt wins over Iat, and the expiry follows it.
func TestP6xBuildPCActnIatAtWins(t *testing.T) {
	g := killFixGrant(t)
	at := int64(1234)
	node := map[string]any{"id": "a", "verb": "refund", "resource": "orders/1"}
	x, err := BuildPCActn(PCActnInput{Grant: g.Grant, Chain: []map[string]any{g.Grant}, Plan: []map[string]any{node}, NodeID: "a", Counter: 1,
		Signer: g.Agent, Aud: "x", Iat: 999, IatAt: &at, TtlMs: 10})
	if err != nil {
		t.Fatal(err)
	}
	if prodInt(t, x["iat"]) != 1234 || prodInt(t, x["exp"]) != 1244 {
		t.Fatalf("iat %v exp %v", x["iat"], x["exp"])
	}
}
