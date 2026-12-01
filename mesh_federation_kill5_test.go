package pca

import (
	"math"
	"testing"
)

func TestM1xMeshNowWithinRefusesNegativeInfinity(t *testing.T) {
	if meshNowWithin(math.Inf(-1), 10) || meshNowWithin(math.Inf(1), math.Inf(1)) || meshNowWithin(math.NaN(), 10) {
		t.Fatal("a non-finite clock is never within")
	}
	if !meshNowWithin(10.0, 10) || meshNowWithin(11.0, 10) {
		t.Fatal("a finite clock is within iff now <= expiresAt")
	}
}

func TestM1xTranslateCapabilityReportsTheCanonicalError(t *testing.T) {
	root, err := MintRoot(killFixKey("m1x-principal"), killFixKey("m1x-holder").Public, []any{}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := []any{map[string]any{"type": "note", "text": "\xed\xa0\x80"}}
	_, want := canonBytes(bad)
	if want == nil {
		t.Fatal("setup: the caveat must be unhashable")
	}
	_, err = TranslateCapability([]any{root}, TranslateArgs{FromGuardian: "a", ToGuardian: "b", Bridge: killFixKey("m1x-bridge"), IssuedAt: 1, AdditionalCaveats: bad})
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestM1xBuildMeshExampleReportsTheMintError(t *testing.T) {
	human, err := meshExampleKey("human")
	if err != nil {
		t.Fatal(err)
	}
	orch, err := meshExampleKey("orchestrator")
	if err != nil {
		t.Fatal(err)
	}
	now := math.NaN()
	scope := map[string]any{"type": "scope", "actions": []any{"payments.refund", "payments.read", "orders.read"}}
	_, want := MintRoot(human, orch.Public, []any{scope, map[string]any{"type": "resource", "prefix": "/orders/"},
		map[string]any{"type": "max_amount", "max": jsNumber(500)}, map[string]any{"type": "expires", "at": jsNumber(now + 3_600_000)},
		map[string]any{"type": "audience", "domains": []any{"org-C"}}}, "", nil)
	ex, err := BuildMeshExample(now)
	if ex != nil || err == nil || (want != nil && err.Error() != want.Error()) {
		t.Fatalf("got %v, want %v", err, want)
	}
}
