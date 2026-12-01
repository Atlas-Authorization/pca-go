package pca

import (
	"strings"
	"testing"
)

func n1xMaaEval(t *testing.T, lifetimeMs int64, corrobLabel string) *maaPinsEval {
	t.Helper()
	ed := l2gEd(t)
	nb := int64(1_795_000_000_000)
	body := map[string]any{"version": int64(1), "issuedAt": nb, "notBefore": nb, "expiresAt": nb + lifetimeMs, "entries": []any{
		l2gEntry("maa-signing-spki", strings.Repeat("a", 64), l2fIss),
		l2gEntry("maa-chain-root-spki", strings.Repeat("c", 64), "root"),
		l2gEntry("maa-chain-intermediate-spki", strings.Repeat("d", 64), "mid"),
		l2gEntry("attest-corroboration", strings.Repeat("b", 64), corrobLabel)}}
	man, err := SignAllowlistManifest(body, "op", "ed25519", ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	return evaluateMaaPins(BuiltinMaaPinsSource{Manifest: man, IssuerKeys: l2gKeys(ed)}, nb)
}

// attest_maa_pins.go evaluateMaaPins: the manifest lifetime cap is exactly 400 days.
func TestN1xMaaPinsLifetimeCapIs400Days(t *testing.T) {
	const max = int64(400 * 24 * 3_600_000)
	if e := n1xMaaEval(t, max, "vantages=3;method=m"); e.err != "" {
		t.Fatalf("a lifetime of exactly 400 days is accepted: %s", e.err)
	}
	if e := n1xMaaEval(t, max+1, "vantages=3;method=m"); e.err == "" {
		t.Fatal("a lifetime one millisecond over 400 days was accepted")
	}
}

// attest_maa_pins.go evaluateMaaPins: a corroboration label that does not parse records zero vantages.
func TestN1xMaaPinsUnparsedCorroborationIsZeroVantages(t *testing.T) {
	e := n1xMaaEval(t, 86_400_000, "not a vantage label")
	if e.err != "corroboration records 0 vantages < required 3" {
		t.Fatalf("%q", e.err)
	}
}
