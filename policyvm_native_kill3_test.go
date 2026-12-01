package pca

import "testing"

// A chain whose leaf hop is not an object has no leaf caveats: the root grant's caveat-language caveats are not evaluated.
func TestN7yPolicyVMNativeNonObjectLeafSkipsCaveatLanguage(t *testing.T) {
	grant := pvnGrant(nil, []any{map[string]any{"type": "max_uses", "id": "u1"}})
	in := pvnInput(grant, pvnReadAction(map[string]any{}))
	in["chain"] = []any{"not a hop"}
	out := DecideNative(in, nil)
	if _, has := out["k1Bound"]; has {
		t.Fatalf("the caveat language must not run, got k1Bound %#v", out["k1Bound"])
	}
	if rs := pvnReasons(t, out); pvnHas(rs, "caveat language") {
		t.Fatalf("no caveat-language reason expected, got %v", rs)
	}
}

// A failed caveat-language result withholds the guardian share even when every other check passes.
func TestN7yPolicyVMNativeCaveatLanguageFailureWithholdsRelease(t *testing.T) {
	grant := pvnGrant(nil, []any{map[string]any{"type": "max_uses", "id": "u1"}})
	out := DecideNative(pvnInput(grant, pvnReadAction(map[string]any{})), nil)
	if rs := pvnReasons(t, out); !pvnHas(rs, "caveat language: max_uses: ") {
		t.Fatalf("precondition: the caveat language must fail, got %v", rs)
	}
	if pvnHas(pvnReasons(t, out), "delegated caveat(s) not satisfied") || pvnHas(pvnReasons(t, out), "root caveat(s)") {
		t.Fatalf("precondition: only the caveat language fails, got %v", pvnReasons(t, out))
	}
	if out["releaseGuardianShare"] != false {
		t.Fatalf("a failed caveat language must not release the share, got %v", out["releaseGuardianShare"])
	}
}
