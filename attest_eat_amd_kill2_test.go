package pca

import (
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"testing"
)

// attest_eat_amd.go eatVerifyAmd: a panic inside verification is a fail-closed refusal that carries the panic text.
func TestN1xEatAmdPanicFailsClosed(t *testing.T) {
	f := g13amdNew(t)
	raw := lane8AmdReport(t, f.vcekKey, bytes.Repeat([]byte{0x3c}, 48), 2, 0)
	if r := eatVerifyAmd(raw, lane8AmdOpts(f, nil)); r["ok"] != true {
		t.Fatalf("setup: %v", r)
	}
	defer func(old func(*ecdsa.PublicKey, []byte, *big.Int, *big.Int) bool) { snpEcdsaVerify = old }(snpEcdsaVerify)
	snpEcdsaVerify = func(*ecdsa.PublicKey, []byte, *big.Int, *big.Int) bool { panic("boom") }
	r := eatVerifyAmd(raw, lane8AmdOpts(f, nil))
	if r["ok"] != false || r["reason"] != "AMD attestation verification error (fail closed): boom" || r["hardwareRoot"] != EatAmdHardwareRootLabel {
		t.Fatalf("%v", r)
	}
}

// attest_eat_amd.go eatVerifyAmd: a bad VCEK is refused even when the ASK and ARK parse.
func TestN1xEatAmdBadVcekIsNotMaskedByGoodBundle(t *testing.T) {
	opts := map[string]any{"vcek": 5, "ask": []byte{1}, "ark": []byte{1}, "trustAnchorArkSpkiSha384": "00", "nowMs": 1.0}
	r := eatVerifyAmd([]byte{}, opts)
	if r["ok"] != false || r["reason"] != "certificate parse failed: a certificate is DER bytes or a PEM string" {
		t.Fatalf("%v", r)
	}
}
