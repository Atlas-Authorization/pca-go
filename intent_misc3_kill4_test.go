package pca

import "testing"

const n4xSiteCellDiffers = "the site cell differs from the cell the wallet derives"

func n4xResignedCell(t *testing.T, r *killIntentReq, coords map[string]any) map[string]any {
	t.Helper()
	body := map[string]any{}
	for k, v := range r.Body {
		body[k] = v
	}
	body["cell"] = map[string]any{"verb": "pay", "coords": coords}
	signed, err := SignIntentRequired(body, "site-1", r.Site, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// Coordinates naming no dimension of the wallet's own space give no cell: the question is refused, never indexed.
func TestN4xWalletRefusesCoordsThatNameNoCell(t *testing.T) {
	r := killFixIntentRequired(t)
	signed := n4xResignedCell(t, r, map[string]any{"elsewhere.path": []any{"fast"}})
	v := IntentWalletCheckIntentRequired(signed, r.Keys, jsNumber(float64(r.Now)), r.Session, r.MapDigest, r.Omega, r.Lifted, r.PCActn)
	if v["ok"] != false || v["reason"] != n4xSiteCellDiffers {
		t.Fatalf("one dimension: %v", v)
	}
	// a verb space with no dimensions has an empty cell, and any coordinates the site names are still refused
	omega0 := map[string]any{"verbs": []any{map[string]any{"verb": "pay", "dims": []any{}}}}
	v = IntentWalletCheckIntentRequired(signed, r.Keys, jsNumber(float64(r.Now)), r.Session, r.MapDigest, omega0, map[string]any{"verb": "pay"}, r.PCActn)
	if v["ok"] != false || v["reason"] != n4xSiteCellDiffers {
		t.Fatalf("no dimensions: %v", v)
	}
}

// A learner that cannot be read aborts the delta with its error and mints nothing.
func TestN4xMintDeltaReturnsTheDeltaError(t *testing.T) {
	_, next := l4DeltaLearners(t)
	grant, salt, cells, ok, err := IntentMintDelta(nil, next, SessionGrantInput{}, nil)
	if err == nil || grant != nil || salt != "" || cells != 0 || ok {
		t.Fatalf("got %v %q %d %v %v", grant, salt, cells, ok, err)
	}
}
