package pca

import "testing"

func TestActionsRulesK8xParseUTCCalendar(t *testing.T) {
	for _, c := range []struct {
		s    string
		want float64
	}{
		{"1970-01-01T00:00:00Z", 0},
		{"2000-03-01T00:00:00Z", 951868800000},
		{"2024-02-29T23:59:59Z", 1709251199000},
		{"1999-12-31T23:59:59Z", 946684799000},
		{"2038-01-19T03:14:07Z", 2147483647000},
		{"2000-02-29T12:34:56Z", 951827696000},
		{"1600-01-01T00:00:00Z", -11676096000000},
		{"1900-03-01T00:00:00Z", -2203891200000},
		{"2100-02-28T06:07:08Z", 4107478028000},
		{"0001-01-01T00:00:00Z", -62135596800000},
		{"0001-03-05T01:02:03Z", -62130149877000},
		{"0000-01-15T00:00:00Z", -62166009600000},
		{"0000-03-01T00:00:00Z", -62162035200000},
		{"2000-01-01T24:00:00Z", 946684800000 + 86400000},
	} {
		got, ok := rbParseUTC(c.s)
		if !ok || got != c.want {
			t.Errorf("%s: got %v %v, want %v", c.s, got, ok, c.want)
		}
	}
}

func TestActionsRulesK8xParseUTCRefusals(t *testing.T) {
	for _, s := range []string{
		"2000-00-01T00:00:00Z", "2000-13-01T00:00:00Z", "2000-01-00T00:00:00Z", "2000-01-32T00:00:00Z",
		"2000-01-01T00:60:00Z", "2000-01-01T00:00:60Z", "2000-01-01T25:00:00Z", "2000-01-01T24:01:00Z", "2000-01-01T24:00:01Z",
	} {
		if got, ok := rbParseUTC(s); ok || got != 0 {
			t.Errorf("%s: got %v %v, want a refusal", s, got, ok)
		}
	}
	if _, ok := rbParseUTC("2000-01-01T23:59:59Z"); !ok {
		t.Error("the last second of a day parses")
	}
	if _, ok := rbParseUTC("2000-01-31T00:00:00Z"); !ok {
		t.Error("day 31 parses")
	}
}

func TestActionsRulesK8xOvernightWindowEndingAtMidnightStopsAtMidnight(t *testing.T) {
	s := rbMinutesOfWeek(map[string]any{"days": []any{"mon"}, "from": "22:00", "to": "00:00"})
	if len(s) != 120 || !s[1440+1320] || !s[1440+1439] || s[2880] {
		t.Fatalf("%d entries, next-day minute 0 set: %v", len(s), s[2880])
	}
}
