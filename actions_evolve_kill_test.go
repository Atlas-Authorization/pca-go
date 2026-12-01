package pca

import (
	"errors"
	"testing"
)

func evolveKillPair(t *testing.T) (del, draft map[string]any) {
	t.Helper()
	for _, d := range ActionBuiltinDefs() {
		switch d["verb"] {
		case "gmail.delete":
			del = deepCopy(d).(map[string]any)
		case "gmail.draft":
			draft = deepCopy(d).(map[string]any)
		}
	}
	if del == nil || draft == nil {
		t.Fatal("builtin pair not found")
	}
	return
}

// actions_evolve.go ActionEvolutionRecords: an added verb is recorded, an unchanged verb is skipped without ending the walk, and a
// def that has no canonical form is an error (never an `added` record with an empty digest).
func TestEvolutionRecordsAddedUnchangedAndBadDef(t *testing.T) {
	del, draft := evolveKillPair(t)

	recs, err := ActionEvolutionRecords("ns", []any{del}, []any{del, draft}, coreRegistry, nil)
	if err != nil || len(recs) != 1 {
		t.Fatalf("added: %v %v", recs, err)
	}
	if r := recs[0].(map[string]any); r["verb"] != "gmail.draft" || r["class"] != "added" || r["from"] != nil {
		t.Fatalf("added record: %v", r)
	}

	changed := deepCopy(draft).(map[string]any)
	changed["title"] = "A different title"
	recs, err = ActionEvolutionRecords("ns", []any{del, draft}, []any{del, changed}, coreRegistry, nil)
	if err != nil || len(recs) != 1 {
		t.Fatalf("unchanged then changed: %v %v", recs, err)
	}
	if r := recs[0].(map[string]any); r["verb"] != "gmail.draft" {
		t.Fatalf("changed record: %v", r)
	}

	bad := deepCopy(draft).(map[string]any)
	bad["title"] = "\xed\xa0\x80"
	if recs, err := ActionEvolutionRecords("ns", []any{del}, []any{del, bad}, coreRegistry, nil); err == nil {
		t.Fatalf("a def with no canonical form must be an error, got %v", recs)
	}
}

// actions_evolve.go ActionSignEvolution: a signing failure is returned.
func TestSignEvolutionReportsSigningError(t *testing.T) {
	del, _ := evolveKillPair(t)
	recs, err := ActionEvolutionRecords("ns", nil, []any{del}, coreRegistry, nil)
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v %v", recs, err)
	}
	old := signBodyFault
	defer func() { signBodyFault = old }()
	signBodyFault = func(string) error { return errors.New("sign down") }
	if out, err := ActionSignEvolution(recs, "k", fill(32, 7)); err == nil {
		t.Fatalf("expected the signing error, got %v", out)
	}
}
