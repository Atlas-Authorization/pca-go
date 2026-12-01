package pca

import (
	"math"
	"strings"
	"testing"
)

func TestDocFromUnitsKill(t *testing.T) {
	cases := []struct {
		in   []uint16
		want string
	}{
		{[]uint16{0xD83D, 0xDE00}, "\U0001F600"},
		{[]uint16{0xD800, 0xDC00}, "\U00010000"},
		{[]uint16{0xD800, 0xDFFF}, "\U000103FF"},
		{[]uint16{0xDBFF, 0xDFFF}, "\U0010FFFF"},
		{[]uint16{0xD83D}, "\xed\xa0\xbd"},
		{[]uint16{0xDC00}, "\xed\xb0\x80"},
		{[]uint16{0xDC00, 0xDC00}, "\xed\xb0\x80\xed\xb0\x80"},
		{[]uint16{0xD800, 0xE000}, "\xed\xa0\x80"},
		{[]uint16{0xD800, 0x0041}, "\xed\xa0\x80A"},
		{[]uint16{0xD7FF, 0xE000}, "퟿"},
		{[]uint16{0xDFFF}, "\xed\xbf\xbf"},
		{[]uint16{'a', 'b'}, "ab"},
	}
	for _, c := range cases {
		if got := docFromUnits(c.in); got != c.want {
			t.Errorf("%x: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestDocCIKill(t *testing.T) {
	if got := docCI("aZ-9"); got != "[aA][zZ]-9" {
		t.Fatal(got)
	}
	if got := docCI("@[`{"); got != "@[`{" {
		t.Fatal(got)
	}
}

func TestDoctorScrubTextKill(t *testing.T) {
	cases := map[string]string{
		"eyJabcde.fghijk.lm":        "[redacted]",
		"eyJabcd.efghi.jk":          "eyJabcd.efghi.jk",
		"Authorization: Bearer abc": "Authorization: [redacted]",
		"Bearer abcdef":             "Bearer [redacted]",
		"Bearer abcde":              "Bearer abcde",
		"basic abcdef":              "basic [redacted]",
		"https://user:pw@host/x":    "https://[redacted]@host/x",
		"password=hunter2":          "password=[redacted]",
		"api_key: abc":              "api_key: [redacted]",
		`token: "abc def"`:          "token: [redacted]",
		strings.Repeat("a", 40):     "[redacted]",
		strings.Repeat("a", 39):     strings.Repeat("a", 39),
		"plain text":                "plain text",
	}
	for in, want := range cases {
		if got := DoctorScrubText(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if DoctorScrubText(float64(12)) != "12" {
		t.Fatal("non-string")
	}
	base := strings.Repeat("a ", 299) + "a" // 599 units
	if got := DoctorScrubText(base + "b"); got != base+"b" {
		t.Fatal("600 units must stay whole")
	}
	if got := DoctorScrubText(base + "bc"); got != base+"b..." {
		t.Fatalf("601 units: %q", got[len(got)-8:])
	}
	if got := DoctorScrubText(base + "\U0001F600"); got != base+"\xed\xa0\xbd..." {
		t.Fatalf("straddling pair: %q", got[len(got)-8:])
	}
	if got := DoctorScrubText(base + "b\U0001F600"); got != base+"b..." {
		t.Fatalf("pair after the cut: %q", got[len(got)-8:])
	}
}

func TestDoctorScrubDeepKill(t *testing.T) {
	for _, arr := range []bool{true, false} {
		wrap := func(v any) any {
			if arr {
				return []any{v}
			}
			return map[string]any{"k": v}
		}
		unwrap := func(v any) any {
			if arr {
				return v.([]any)[0]
			}
			return v.(map[string]any)["k"]
		}
		// depth 8 is scrubbed, depth 9 is left as it is
		at8 := DoctorScrubDeep(wrap("password=x"), 8)
		if unwrap(at8) != "password=[redacted]" {
			t.Fatalf("arr=%v depth 8 not scrubbed: %v", arr, at8)
		}
		in9 := wrap("password=x")
		at9 := DoctorScrubDeep(in9, 9)
		if unwrap(at9) != "password=x" {
			t.Fatalf("arr=%v depth 9 scrubbed: %v", arr, at9)
		}
	}
}

func TestDocPadEndKill(t *testing.T) {
	if docPadEnd("ab", 4) != "ab  " || docPadEnd("ab", 2) != "ab" || docPadEnd("abc", 2) != "abc" {
		t.Fatal("padEnd")
	}
}

func TestDocParseDateKill(t *testing.T) {
	good := map[string]float64{
		"Sun, 06 Nov 1994 08:49:37 GMT":      784111777000,
		"06 Nov 1994 08:49:37 utc":           784111777000,
		"06 Nov 1994 08:49:37 UT":            784111777000,
		"06 Nov 1994 08:49:37 Z":             784111777000,
		"06 Nov 1994 08:49 GMT":              784111740000,
		"Sun, 06 November 1994 08:49:37 GMT": 784111777000,
		"06 Nov 1994 08:49:37 +0530":         784091977000,
		"06 Nov 1994 08:49:37 -0530":         784131577000,
		"06 Nov 1994 24:00:00 GMT":           784166400000,
		"31 Nov 1994 00:00:00 GMT":           786240000000,
		"01 Jan 0001 00:00:00 GMT":           -62135596800000,
		"  Sun, 06 Nov 1994 08:49:37 GMT  ":  784111777000,
		"1994-11-06":                         784080000000,
		"2000-02-29":                         951782400000,
		"2000-04-30":                         957052800000,
		"2000-01-01T24:00:00Z":               946771200000,
		"2000-01-01T23:59:59.9Z":             946771199900,
		"2000-01-01T23:59:59.123456789Z":     946771199123,
		"2000-01-01T10:00:00+05:30":          946701000000,
		"2000-01-01T10:00:00-05:30":          946740600000,
		"2000-01-01T00:00Z":                  946684800000,
	}
	for in, want := range good {
		if got := docParseDate(in); got != want {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
	bad := []string{
		"", "nope", "06 Xyz 1994 08:49:37 GMT", "00 Nov 1994 08:49:37 GMT", "32 Nov 1994 08:49:37 GMT",
		"06 Nov 0000 08:49:37 GMT", "06 Nov 1994 25:00:00 GMT", "06 Nov 1994 24:01:00 GMT", "06 Nov 1994 24:00:01 GMT",
		"06 Nov 1994 08:60:00 GMT", "06 Nov 1994 08:49:60 GMT",
		"2001-02-29", "2000-04-31", "2000-00-10", "2000-13-10", "2000-01-00", "0000-01-01",
		"2000-01-01T24:00:00.5Z", "2000-01-01T24:01:00Z", "2000-01-01T24:00:01Z", "2000-01-01T25:00:00Z",
		"2000-01-01T00:60:00Z", "2000-01-01T00:00:60Z", "2000-01-01T00:00:00",
	}
	for _, in := range bad {
		if got := docParseDate(in); !math.IsNaN(got) {
			t.Errorf("%q: got %v want NaN", in, got)
		}
	}
}
