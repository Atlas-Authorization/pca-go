package pca

import "testing"

func TestM6xEvolutionRecordsChangedBadNextDefIsAnError(t *testing.T) {
	_, draft := evolveKillPair(t)
	bad := deepCopy(draft).(map[string]any)
	bad["title"] = "\xed\xa0\x80"
	if recs, err := ActionEvolutionRecords("ns", []any{draft}, []any{bad}, coreRegistry, nil); err == nil {
		t.Fatalf("a changed def with no canonical next form must be an error, got %v", recs)
	}
}
