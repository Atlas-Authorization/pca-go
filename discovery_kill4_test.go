package pca

import (
	"strings"
	"testing"
)

func TestP1xParseDiscoveryIntentMustBeAnObject(t *testing.T) {
	for _, v := range []any{"x", nil, []any{}} {
		out, err := ParseDiscoveryIntent(v)
		if out != nil || err == nil || err.Error() != "parseDiscoveryDocument: intent must be an object" {
			t.Errorf("%v: %v %v", v, out, err)
		}
	}
}

func TestP1xParseDiscoveryIntentTierBounds(t *testing.T) {
	parse := func(tiers any) (map[string]any, error) {
		return ParseDiscoveryIntent(map[string]any{"versions": []any{jsNumber(1)}, "tiers": tiers})
	}
	out, err := parse(map[string]any{"a": jsNumber(4), "b": jsNumber(0)})
	if err != nil {
		t.Fatalf("0 and 4 are the ends of the range: %v", err)
	}
	if tiers, _ := out["tiers"].(map[string]any); len(tiers) != 2 {
		t.Fatalf("tiers: %v", out["tiers"])
	}
	for _, bad := range []any{jsNumber(5), jsNumber(-1), jsNumber(1.5), "1"} {
		if _, err := parse(map[string]any{"a": bad}); err == nil || err.Error() != "parseDiscoveryDocument: intent.tiers values must be integers 0..4" {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := parse("x"); err == nil || err.Error() != "parseDiscoveryDocument: intent.tiers must be an object" {
		t.Errorf("tiers that is not an object: %v", err)
	}
	if out, err := ParseDiscoveryIntent(map[string]any{"versions": []any{jsNumber(1)}}); err != nil || ixHas(out, "tiers") {
		t.Errorf("absent tiers stay absent: %v %v", out, err)
	}
}

func p1xNeedOfCanonicalLength(t *testing.T, want int) map[string]any {
	t.Helper()
	scopes := make([]any, 8)
	for i := range scopes {
		scopes[i] = strings.Repeat(string(rune('a'+i)), 128)
	}
	need := map[string]any{"v": jsNumber(1), "kind": "scope", "verb": "v", "resource": "", "scopes": scopes}
	base, err := Canonicalize(need)
	if err != nil {
		t.Fatal(err)
	}
	n := want - len(base)
	if n < 0 || n > 512 {
		t.Fatalf("fixture: cannot reach %d bytes (resource of %d)", want, n)
	}
	need["resource"] = strings.Repeat("r", n)
	if c, err := Canonicalize(need); err != nil || len(c) != want {
		t.Fatalf("fixture: canonical length %d %v", len(c), err)
	}
	return need
}

func TestP1xEncodePcaNeedHeaderLimitIsInclusive(t *testing.T) {
	// 1536 canonical bytes encode to exactly 2048 base64url characters
	enc, err := EncodePcaNeed(p1xNeedOfCanonicalLength(t, 1536))
	if err != nil || len(enc) != 2048 {
		t.Fatalf("a header value of exactly 2048 characters is allowed: %d %v", len(enc), err)
	}
	enc, err = EncodePcaNeed(p1xNeedOfCanonicalLength(t, 1537))
	if err == nil || enc != "" || err.Error() != "encodePcaNeed: the need is too large for a header" {
		t.Fatalf("one byte more is refused: %q %v", enc, err)
	}
}

func TestP1xEncodePcaNeedReturnsACanonicalizationFailure(t *testing.T) {
	need := map[string]any{"v": jsNumber(1), "kind": "scope", "verb": sbxKillLoneSurrogate, "resource": "r"}
	if code := ValidateA2ANeed(need); code != "" {
		t.Fatalf("fixture: %s", code)
	}
	enc, err := EncodePcaNeed(need)
	if err == nil || enc != "" || !strings.HasPrefix(err.Error(), "encodePcaNeed: ") {
		t.Fatalf("%q %v", enc, err)
	}
}

func TestP1xPcaNeedFromChallenge(t *testing.T) {
	need := map[string]any{"v": jsNumber(1), "kind": "scope", "verb": "gmail.send", "resource": "r1"}
	enc, err := EncodePcaNeed(need)
	if err != nil {
		t.Fatal(err)
	}
	got, code, found := PcaNeedFromChallenge(`Bearer realm="x", pca_need="` + enc + `"`)
	if !found || code != "" || got["verb"] != "gmail.send" || got["resource"] != "r1" {
		t.Fatalf("a challenge with a need: %v %q %v", got, code, found)
	}
	got, code, found = PcaNeedFromChallenge(`Bearer realm="x"`)
	if found || got != nil || code != "" {
		t.Fatalf("a challenge without a need: %v %q %v", got, code, found)
	}
	got, code, found = PcaNeedFromChallenge(`Bearer pca_need="!!"`)
	if !found || got != nil || code == "" {
		t.Fatalf("a malformed need is found but refused: %v %q %v", got, code, found)
	}
}
