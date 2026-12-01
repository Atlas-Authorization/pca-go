package pca

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
)

// A signed statement whose validity window is missing a bound or ends before it starts is refused as malformed.
func TestZkVerifyMalformedValidityWindow(t *testing.T) {
	seed := sha256.Sum256([]byte("zk kill validity window"))
	prover, err := CreateAttestedComplianceProver(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	pcactn := map[string]any{"action": map[string]any{"verb": "read", "resource": "doc:1"}, "plan": map[string]any{"root": "plan-root"}}
	actionCommit, _ := ActionCommitment(pcactn)
	v, err := CreateZkVerifier(ZkVerifierOpts{TrustedProverKeys: []string{prover.PublicKey}, Now: func() int64 { return 1500 }})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(edit func(st map[string]any)) ZkHookResult {
		st := map[string]any{"v": json.Number("1"), "mode": "attested-vm", "action_commit": actionCommit, "policy_commit": "grant-1", "plan_commit": "plan-root",
			"released": true, "r": json.Number("0"), "issued_at": json.Number("1000"), "expires_at": json.Number("2000"), "prover": prover.PublicKey}
		edit(st)
		msg, err := zkStatementMessage(st)
		if err != nil {
			t.Fatal(err)
		}
		st["sig"] = B64u(prover.key.Sign(msg))
		p := map[string]any{"action": pcactn["action"], "plan": pcactn["plan"], "zk_compliance": st}
		return v.Verify(map[string]any{"pcactn": p, "grant": map[string]any{"id": "grant-1"}})
	}
	const want = "malformed statement validity window"
	for name, edit := range map[string]func(st map[string]any){
		"no issued_at":  func(st map[string]any) { delete(st, "issued_at") },
		"no expires_at": func(st map[string]any) { delete(st, "expires_at") },
		"ends before":   func(st map[string]any) { st["issued_at"], st["expires_at"] = json.Number("2000"), json.Number("1000") },
		"string bounds": func(st map[string]any) { st["issued_at"], st["expires_at"] = "1000", "2000" },
	} {
		if r := sign(edit); r.OK || !r.Enforced || r.Reason != want {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
