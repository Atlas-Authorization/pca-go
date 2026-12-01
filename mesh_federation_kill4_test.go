package pca

import (
	"strings"
	"testing"
)

// A pq pin that is not a string is dropped: it never becomes an empty pin that an empty pq_pk would satisfy.
func TestN4zVerifyTranslatedIgnoresANonStringPqPin(t *testing.T) {
	root := map[string]any{
		"id": "x", "issuer": "i", "holder": "h", "body_digest": "d", "sig": "s",
		"caveats": []any{}, "alg": "ml-dsa-65", "pq_pk": "",
	}
	tc := map[string]any{
		"source": []any{root}, "fromGuardian": "a", "toGuardian": "b", "bridge": "br",
		"source_tip": "t", "sig": "s", "caveats": []any{}, "issued_at": float64(1),
	}
	res := VerifyTranslatedCapability(tc, map[string]any{"pqPins": map[string]any{"i": float64(5)}})
	why, _ := res["reason"].(string)
	if res["ok"] != false || !strings.Contains(why, "needs a PQ key pinned") {
		t.Fatalf("got %v", res)
	}
}

// A cross-reference that cannot be hashed is malformed, not a mismatch against an empty commitment.
func TestN4zVerifyCrossReferenceRefusesAnUnhashableReference(t *testing.T) {
	x := map[string]any{"action_digest": "d", "fromGuardian": "a", "toGuardian": "b", "nonce": "n", "at": 1e300}
	anchors := map[string]any{
		"from": map[string]any{"domain": "a", "commit": "c", "sig": "s", "seq": float64(1)},
		"to":   map[string]any{"domain": "b", "commit": "c", "sig": "s", "seq": float64(1)},
	}
	res := VerifyCrossReference(x, anchors)
	if res["ok"] != false || res["reason"] != "malformed cross-reference" {
		t.Fatalf("got %v", res)
	}
}
