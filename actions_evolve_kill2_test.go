package pca

import "testing"

func TestN2xEvolutionRecordsRemovedBadDefIsAnError(t *testing.T) {
	del, draft := evolveKillPair(t)
	bad := deepCopy(draft).(map[string]any)
	bad["title"] = "\xed\xa0\x80"
	if recs, err := ActionEvolutionRecords("ns", []any{del, bad}, []any{del}, coreRegistry, nil); err == nil {
		t.Fatalf("a removed def with no canonical form must be an error, got %v", recs)
	}
}

func TestN2xEvolutionErrorReportsRecordsError(t *testing.T) {
	del, _ := evolveKillPair(t)
	got := ActionEvolutionError("ns", nil, []any{del, del}, []any{}, []any{}, coreRegistry, nil)
	if len(got) < len("evolution error: ") || got[:len("evolution error: ")] != "evolution error: " {
		t.Fatalf("a duplicate verb is an evolution error: %q", got)
	}
}

func TestN2xEvolutionErrorComparesRecordsOrderIndependentOfVerbPrefix(t *testing.T) {
	del, _ := evolveKillPair(t)
	d1, d2 := deepCopy(del).(map[string]any), deepCopy(del).(map[string]any)
	d1["verb"], d2["verb"] = "a.b", "a.b_c"
	next := []any{d1, d2}
	recs, err := ActionEvolutionRecords("ns", nil, next, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := fill(32, 7)
	signed, err := ActionSignEvolution(recs, "k", seed)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	keys := []any{map[string]any{"kid": "k", "pk": kp.Public}}
	if got := ActionEvolutionError("ns", nil, next, signed, keys, coreRegistry, nil); got != "" {
		t.Fatalf("matching records: %q", got)
	}
	rev := []any{signed[1], signed[0]}
	if got := ActionEvolutionError("ns", nil, next, rev, keys, coreRegistry, nil); got != "" {
		t.Fatalf("reordered records: %q", got)
	}
}
