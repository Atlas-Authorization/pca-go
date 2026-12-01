package pca

import "testing"

func TestM6xRenderQuestionShortCellFailsWithTheNamedMessage(t *testing.T) {
	vs := map[string]any{"verb": "zz.one", "dims": []any{ixKillNumDim()}}
	ixKillThrows(t, "cell index missing", func() { ixRenderQuestion(vs, []any{}, map[string]any{}) })
}

func TestM6xLowerFirstChecksTheFirstByteForNewline(t *testing.T) {
	if got := ixLowerFirst("A\nb"); got != "a\nb" {
		t.Fatalf("got %q", got)
	}
	if got := ixLowerFirst("A"); got != "a" {
		t.Fatalf("got %q", got)
	}
}

// 0100-03-01 is day 36524 of its 400-year cycle: 100 years in, the century rule drops a leap day.
func TestM6xIsoCalendarCenturyRule(t *testing.T) {
	const day = int64(86400000)
	if got := ixIso(float64(-682944*day), true); got != "0100-03-01T00:00:00.000Z" {
		t.Fatalf("got %q", got)
	}
}
