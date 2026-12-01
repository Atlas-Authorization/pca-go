package pca

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func ixKillKey(b byte) (seedB64, pubB64 string) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = b
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(seed), base64.RawURLEncoding.EncodeToString(pub)
}

func ixKillStatement() map[string]any {
	return map[string]any{"layer": "L", "session": "s", "seq": 1.0, "map_digest": "d", "prev": "p"}
}

func TestKill2SignLayerApprovalRefusesABadSeed(t *testing.T) {
	_, err := ixTry(func() any { return ixSignLayerApproval(ixKillStatement(), "AAAA") })
	if err == nil || err.Error() != "secret key must be a 32-byte seed" {
		t.Fatalf("bad seed: %v", err)
	}
}

func TestKill2QuorumSecondApprovalIsIgnoredOnce(t *testing.T) {
	seedA, pubA := ixKillKey(1)
	_, pubB := ixKillKey(2)
	good := ixSignLayerApproval(ixKillStatement(), seedA)
	dup := ixSignLayerApproval(ixKillStatement(), seedA)
	dup["sig"] = strings.Repeat("A", 86) // a well-formed but wrong signature
	res := ixVerifyQuorumApprovals([]any{good, dup}, []any{pubA, pubB}, map[string]any{"kind": "unanimity"}, ixKillStatement())
	ign, _ := res["ignored"].([]any)
	if len(ign) != 1 {
		t.Fatalf("ignored: %v", ign)
	}
	e, _ := ign[0].(map[string]any)
	if e["index"] != 1.0 || e["reason"] != "second approval from the same member" {
		t.Fatalf("entry: %v", e)
	}
	if signers, _ := res["signers"].([]any); len(signers) != 1 || signers[0] != pubA {
		t.Fatalf("signers: %v", res["signers"])
	}
	if res["ok"] != false {
		t.Fatalf("unanimity with one of two approvals: %v", res["ok"])
	}
}
