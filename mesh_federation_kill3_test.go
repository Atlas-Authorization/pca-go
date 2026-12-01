package pca

import (
	"math"
	"testing"
)

func n4yTranslated(t *testing.T, caveats []any) map[string]any {
	t.Helper()
	principal, bridge := killFixKey("n4y-principal"), killFixKey("n4y-bridge")
	root, err := MintRoot(principal, killFixKey("n4y-holder").Public, caveats, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := TranslateCapability([]any{root}, TranslateArgs{FromGuardian: "a", ToGuardian: "b", Bridge: bridge, IssuedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	if res := VerifyTranslatedCapability(tc); res["ok"] != true {
		t.Fatalf("control: %v", res)
	}
	return tc
}

func TestN4yVerifyTranslatedRefusesATipThatCannotBeHashed(t *testing.T) {
	tc := n4yTranslated(t, []any{})
	// an unsigned extra member does not break the chain signatures, but the tip's content hash covers it
	tc["source"].([]any)[0].(map[string]any)["x"] = math.NaN()
	res := VerifyTranslatedCapability(tc)
	if res["ok"] != false || res["reason"] != meshMalformedTranslated {
		t.Fatalf("got %v", res)
	}
}

func TestN4yVerifyTranslatedRefusesACaveatThatCannotBeHashed(t *testing.T) {
	tc := n4yTranslated(t, []any{map[string]any{"type": "max_amount", "max": float64(500)}})
	tc["caveats"] = []any{map[string]any{"type": "max_amount", "max": float64(500), "x": math.NaN()}}
	res := VerifyTranslatedCapability(tc)
	if res["ok"] != false || res["reason"] != meshMalformedTranslated {
		t.Fatalf("got %v", res)
	}
}
