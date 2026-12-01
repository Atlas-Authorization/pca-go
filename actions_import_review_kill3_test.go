package pca

import (
	"strings"
	"testing"
)

// A def that is not a well-formed action def makes the digest step panic; verification must fail closed, never panic.
func TestM1xVerifyAttestationRecoversFromAPanic(t *testing.T) {
	d := map[string]any{"review": map[string]any{"state": "confirmed", "attestation": map[string]any{
		"sig": "x", "facts_digest": "x", "final_traits": []any{}, "dismissed": []any{}, "ts": jsNumber(100), "reviewer_kid": "rev-1"}}}
	res := ActionVerifyAttestation(d, coreRegistry, l7irPins(t, "rev-1", "reviewer"))
	if res["ok"] != false || res["reason"] != "malformed" {
		t.Fatalf("got %v", res)
	}
}

// A declared blast below the traits' floor is reported as a clamp.
func TestM1xPrepareReviewBlastClamp(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed"}
	d["effects"] = []any{"pay"}
	d["blast"] = map[string]any{"radius": "one"}
	hfl, err := coreRegistry.floorOf(hintTraits(d))
	if err != nil || hfl.Blast <= 50_000 {
		t.Fatalf("fixture: floor %d %v", hfl.Blast, err)
	}
	out, err := ActionPrepareReview(d, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	clamps, _ := out["effective"].(map[string]any)["clamps"].([]any)
	found := false
	for _, c := range clamps {
		if m, _ := c.(map[string]any); m["field"] == "blast_ppm" && m["declared"] == 50_000 && m["floor"] == hfl.Blast {
			found = true
		}
	}
	if !found {
		t.Fatalf("clamps %v", clamps)
	}
}

// The effective-view error wins over the later digest error.
func TestM1xPrepareReviewEffectiveViewErrorComesFirst(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed"}
	d["effects"] = []any{"delete"}
	d["title"] = "\xed\xa0\x80"
	_, err := ActionPrepareReview(d, Registry{}, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "unknown_trait: unknown trait '") {
		t.Fatalf("got %v", err)
	}
}
