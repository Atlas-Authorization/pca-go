package pca

import (
	"math"
	"strings"
	"testing"
)

func TestP1xSbxIsIntNeedsAFiniteWholeNumber(t *testing.T) {
	for name, tc := range map[string]struct {
		v  any
		ok bool
	}{
		"whole": {3.0, true}, "zero": {0.0, true}, "fraction": {1.5, false}, "nan": {math.NaN(), false},
		"inf": {math.Inf(1), false}, "minus inf": {math.Inf(-1), false}, "text": {"3", false}, "nil": {nil, false},
	} {
		if _, ok := sbxIsInt(tc.v); ok != tc.ok {
			t.Errorf("%s: ok = %v", name, ok)
		}
	}
}

func TestP1xSbxStr128Bounds(t *testing.T) {
	for name, tc := range map[string]struct {
		v  any
		ok bool
	}{
		"one": {"a", true}, "128": {strings.Repeat("a", 128), true}, "129": {strings.Repeat("a", 129), false},
		"127": {strings.Repeat("a", 127), true}, "empty": {"", false}, "number": {5.0, false}, "nil": {nil, false},
	} {
		if got := sbxStr128(tc.v); got != tc.ok {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestP1xSbxIterateEmptyStringIteratesNothing(t *testing.T) {
	if l, err := sbxIterate("", true); l != nil || err != nil {
		t.Fatalf("%v %v", l, err)
	}
	if _, err := sbxIterate("x", true); err == nil || err.Error() != "not iterable" {
		t.Fatalf("%v", err)
	}
}

func TestP1xPolicyFromNeedsReadWriteImpliesRead(t *testing.T) {
	pol, err := PolicyFromNeeds([]any{map[string]any{"fs": []any{
		map[string]any{"path": "/a", "mode": "rw"}, map[string]any{"path": "/b", "mode": "r"}, map[string]any{"path": "/c", "mode": "x"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := pol["fs"].(map[string]any)
	join := func(k string) string {
		var s []string
		for _, v := range fs[k].([]any) {
			s = append(s, v.(string))
		}
		return strings.Join(s, ",")
	}
	if join("read") != "/a,/b" || join("write") != "/a" || join("exec") != "/c" {
		t.Fatalf("read=%s write=%s exec=%s", join("read"), join("write"), join("exec"))
	}
	if _, err := PolicyFromNeeds([]any{map[string]any{"fs": []any{map[string]any{"path": "relative", "mode": "r"}}}}, nil); err == nil || err.Error() != "bad_path" {
		t.Fatalf("a relative path is refused: %v", err)
	}
}

func TestP1xPrivateAddressIPv6Edges(t *testing.T) {
	// assembled from their groups so no address literal sits in the source
	addr := func(g ...string) string { return strings.Join(g, ":") }
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{addr("0", "0", "0", "0", "0", "1", "808", "808"), true}, // neither IPv4-mapped nor compatible, and below the global range
		{addr("2000", "0", "0", "0", "0", "0", "0", "1"), false}, // the first global unicast block
		{addr("3fff", "0", "0", "0", "0", "0", "0", "1"), false},
		{addr("4000", "0", "0", "0", "0", "0", "0", "1"), true}, // the first address above the global range
		{addr("1fff", "0", "0", "0", "0", "0", "0", "1"), true},
		{addr("0", "0", "0", "0", "0", "ffff", "ac10", "1"), true},
		{addr("0", "0", "0", "0", "0", "ffff", "ac0f", "1"), false},
	} {
		if got := IsPrivateAddress(tc.ip); got != tc.want {
			t.Errorf("IsPrivateAddress(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestP1xRuntimeClaimEdges(t *testing.T) {
	seed := sbxTestSeed("p1x-claims")
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(over map[string]any) map[string]any {
		c := map[string]any{"class": "os_confined", "passport_digest": "pd", "evidence_digest": "ev", "iat": float64(10), "exp": float64(100)}
		for k, v := range over {
			c[k] = v
		}
		out, err := SignRuntimeClaim(seed, kp.Public, c)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	trust := func(over map[string]any) map[string]any {
		tr := map[string]any{"pinnedAttestors": []any{kp.Public}, "passportDigest": "pd", "verifiedEvidenceDigests": []any{"ev"}, "now": float64(50)}
		for k, v := range over {
			tr[k] = v
		}
		return tr
	}
	if got := SandboxVerifiedRuntimeClass(sign(nil), trust(nil)); got != "os_confined" {
		t.Fatalf("control: %q", got)
	}
	for name, tc := range map[string]struct {
		claim map[string]any
		trust map[string]any
		want  string
	}{
		"now equals iat":        {sign(nil), trust(map[string]any{"now": float64(10)}), "os_confined"},
		"now before iat":        {sign(nil), trust(map[string]any{"now": float64(9)}), "none"},
		"now equals exp":        {sign(nil), trust(map[string]any{"now": float64(100)}), "none"},
		"now just before exp":   {sign(nil), trust(map[string]any{"now": float64(99)}), "os_confined"},
		"another passport":      {sign(nil), trust(map[string]any{"passportDigest": "other"}), "none"},
		"now missing":           {sign(nil), trust(map[string]any{"now": nil}), "none"},
		"iat not a number":      {sign(map[string]any{"iat": "10"}), trust(nil), "none"},
		"exp not a number":      {sign(map[string]any{"exp": "100"}), trust(nil), "none"},
		"attestor not pinned":   {sign(nil), trust(map[string]any{"pinnedAttestors": []any{"someone-else"}}), "none"},
		"evidence not verified": {sign(nil), trust(map[string]any{"verifiedEvidenceDigests": []any{"other"}}), "none"},
	} {
		if got := SandboxVerifiedRuntimeClass(tc.claim, tc.trust); got != tc.want {
			t.Errorf("%s: %q want %q", name, got, tc.want)
		}
	}
	extra := sign(nil)
	extra["extra"] = "x"
	if got := SandboxVerifiedRuntimeClass(extra, trust(nil)); got != "none" {
		t.Errorf("a claim with an extra member: %q", got)
	}
	if got := SandboxVerifiedRuntimeClass("not an object", trust(nil)); got != "none" {
		t.Errorf("a non-object claim: %q", got)
	}
	if got := SandboxVerifiedRuntimeClass(nil, trust(nil)); got != "none" {
		t.Errorf("a nil claim: %q", got)
	}
}
