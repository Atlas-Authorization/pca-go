package pca

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// pqtKillDeep is an action whose canonical form fails (nesting deeper than the canonicalizer's limit).
func pqtKillDeep() map[string]any {
	var v any = "x"
	for i := 0; i < 40; i++ {
		v = map[string]any{"a": v}
	}
	return map[string]any{"deep": v}
}

func TestPqtKillNegativeInfinityIsNotAnInteger(t *testing.T) {
	if pqtIsInteger(json.Number("-Infinity")) || pqtIsInteger(json.Number("Infinity")) {
		t.Fatal("an infinity is not an integer")
	}
}

func TestPqtKillJsStr(t *testing.T) {
	if got := pqtJsStr(pqtAbsent); got != "undefined" {
		t.Fatalf("absent: %q", got)
	}
	if got := pqtJsStr(map[string]any{}); got != "[object Object]" {
		t.Fatalf("object: %q", got)
	}
	if got := pqtJsStr([]any{json.Number("1")}); got != "[1]" {
		t.Fatalf("non-number fallback: %q", got)
	}
	if got := pqtJsStr(json.Number("2.5")); got != "2.5" {
		t.Fatalf("number: %q", got)
	}
}

func TestPqtKillSignerSetCommitmentBounds(t *testing.T) {
	pk := b64.EncodeToString(make([]byte, 32))
	full := make([]any, MaxGroupSize)
	for i := range full {
		full[i] = map[string]any{"identifier": pqtIntNum(i + 1), "publicKey": pk}
	}
	if s, err := SignerSetCommitment(full); err != nil || s == "" {
		t.Fatalf("a full-size group is accepted: %q %v", s, err)
	}
	s, err := SignerSetCommitment([]any{"x"})
	if s != "" || err == nil || err.Error() != "signerSetCommitment: participant must be an object" {
		t.Fatalf("non-object: %q %v", s, err)
	}
	dup := []any{
		map[string]any{"identifier": pqtIntNum(1), "publicKey": pk},
		map[string]any{"identifier": pqtIntNum(1), "publicKey": pk},
	}
	s, err = SignerSetCommitment(dup)
	if s != "" || err == nil || err.Error() != "signerSetCommitment: duplicate participant identifier" {
		t.Fatalf("duplicate: %q %v", s, err)
	}
}

func TestPqtKillHybridSignRefusesZeroThreshold(t *testing.T) {
	_, err := HybridThresholdSign(map[string]any{}, HybridFrost{T: 0}, nil, nil)
	if err == nil || err.Error() != "hybridThresholdSign: frost.t must be a positive integer (got 0)" {
		t.Fatalf("t=0: %v", err)
	}
}

func TestPqtKillFoldEmptyAction(t *testing.T) {
	out, err := FoldHybridStepUp(map[string]any{}, map[string]any{"frost": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	pc := out["pcactn"].(map[string]any)
	shares := pc["threshold"].(map[string]any)["shares"].([]any)
	if len(shares) != 1 || shares[0].(map[string]any)["role"] != "guardian" {
		t.Fatalf("shares: %v", shares)
	}
}

func TestPqtKillHybridMalformedActionReason(t *testing.T) {
	r := VerifyHybridThreshold(pqtKillDeep(), map[string]any{"v": json.Number("2")}, map[string]any{"pqPublicKeys": []any{}})
	if r["ok"] != false || r["frost"] != false || r["reason"] != "malformed action or verifier options" {
		t.Fatalf("result: %v", r)
	}
}

func TestPqtKillHookSnapshotsOptions(t *testing.T) {
	opts := map[string]any{"pqPublicKeys": []any{}}
	hook, err := CreateHybridThresholdVerifier(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts["groupDescriptor"] = map[string]any{}
	r, err := hook(map[string]any{})
	if err != nil || r["ok"] != false || r["reason"] != "no signed group descriptor: the threshold is unattested" {
		t.Fatalf("hook must read the snapshot taken at creation: %v %v", r, err)
	}
}

func TestPqtKillHookRejectsNonCanonicalGroupKey(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	sk := ed25519.NewKeyFromSeed(seed)
	d := map[string]any{"v": pqtIntNum(GroupDescriptorVersion), "suite": GroupSuite, "groupPublicKey": "not-a-key", "t": pqtIntNum(1), "n": pqtIntNum(1), "signerSetCommitment": "ssc"}
	db, err := pqtDescriptorBytes(d)
	if err != nil {
		t.Fatal(err)
	}
	auth := b64.EncodeToString(sk.Public().(ed25519.PublicKey))
	signed := map[string]any{"descriptor": d, "authority": auth, "sig": b64.EncodeToString(ed25519.Sign(sk, db))}
	opts := map[string]any{"groupKey": "not-a-key", "t": pqtIntNum(1), "trustedAuthorities": []any{auth}, "groupDescriptor": signed, "pqPublicKeys": []any{}}
	if reason := pqtCheckDescriptor(opts); reason != "" {
		t.Fatalf("fixture descriptor must verify: %s", reason)
	}
	hook, err := CreateHybridThresholdVerifier(opts)
	if err != nil {
		t.Fatal(err)
	}
	r, err := hook(map[string]any{})
	if err != nil || r["ok"] != false || r["reason"] != "trusted FROST group key is not a canonical b64u(32) point" {
		t.Fatalf("result: %v %v", r, err)
	}
}

func TestPqtKillStepUpErrorsAndThresholdCheck(t *testing.T) {
	// a pcactn that cannot be canonicalised is an error, not a verdict
	_, err := VerifyHybridStepUp(map[string]any{"pcactn": pqtKillDeep()}, map[string]any{"pqPublicKeys": []any{}})
	if err == nil {
		t.Fatal("an un-canonicalisable pcactn must be an error")
	}
	// the pool error is reported before the canonicalisation error
	_, err = VerifyHybridStepUp(map[string]any{"pcactn": pqtKillDeep()}, map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "normalizePqQuorumPool") {
		t.Fatalf("pool error first: %v", err)
	}
	// the hook verdict is always recorded as the core check "threshold"
	out, err := VerifyHybridStepUp(map[string]any{"pcactn": map[string]any{}}, map[string]any{"pqPublicKeys": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	core := out["core"].(Verdict)
	v, has := core.Checks["threshold"]
	if !has || v {
		t.Fatalf("threshold check must be recorded as false: %v %v", v, has)
	}
	if out["allow"] != false {
		t.Fatalf("allow: %v", out["allow"])
	}
}
