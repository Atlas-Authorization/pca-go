package pca

import (
	"testing"
	"time"
)

func TestX509KillOpenSslTimeFieldsAndBounds(t *testing.T) {
	ms := func(y int, mo time.Month, d, h, mi, s int) int64 {
		return time.Date(y, mo, d, h, mi, s, 0, time.UTC).UnixMilli()
	}
	// every field is read from its own group (distinct values catch a shifted group index)
	if got, ok := ParseOpenSslTime("Jan  2 03:04:05 2020 GMT"); !ok || got != ms(2020, time.January, 2, 3, 4, 5) {
		t.Errorf("distinct fields: %d %v", got, ok)
	}
	if got, ok := ParseOpenSslTime("Dec 31 23:59:59 1999 GMT"); !ok || got != ms(1999, time.December, 31, 23, 59, 59) {
		t.Errorf("upper bounds are valid: %d %v", got, ok)
	}
	if got, ok := ParseOpenSslTime("Jan  1 00:00:00 2000 GMT"); !ok || got != ms(2000, time.January, 1, 0, 0, 0) {
		t.Errorf("lower bounds are valid: %d %v", got, ok)
	}
	if got, ok := ParseOpenSslTime("Jan  1 00:00:00.250 2000 GMT"); !ok || got != ms(2000, time.January, 1, 0, 0, 0)+250 {
		t.Errorf("fraction: %d %v", got, ok)
	}
	for _, bad := range []string{
		"Foo  1 00:00:00 2020 GMT", // not a month name: must not read as January
		"Jan 32 00:00:00 2020 GMT",
		"Jan  0 00:00:00 2020 GMT",
		"Jan  1 24:00:00 2020 GMT",
		"Jan  1 00:60:00 2020 GMT", // would roll into 01:00 on the same day
		"Jan  1 00:00:60 2020 GMT", // would roll into 00:01 on the same day
		"Feb 30 00:00:00 2020 GMT",
		"Feb 29 00:00:00 2021 GMT",
	} {
		if got, ok := ParseOpenSslTime(bad); ok {
			t.Errorf("%q accepted as %d", bad, got)
		}
	}
}
