package pca

import (
	"strings"
	"testing"
)

// pbkTs parses a CEL timestamp literal; rejected is true only for the translator's own rejection.
func pbkTs(s string) (ms float64, rejected bool) {
	defer func() {
		if r := recover(); r != nil {
			_, rejected = r.(*pbReject)
			if !rejected {
				panic(r)
			}
		}
	}()
	return pbParseTimestamp(s, 0), false
}

func TestPbCelTimestampValues(t *testing.T) {
	for s, want := range map[string]float64{
		"1970-01-01T00:00:00Z":     0,
		"2000-03-01T00:00:00Z":     951868800000,
		"2000-02-29T12:34:56.789Z": 951827696789,
		"2024-01-15T10:00:00Z":     1705312800000,
		"1999-12-31T23:59:59Z":     946684799000,
	} {
		if got, rej := pbkTs(s); rej || got != want {
			t.Errorf("%s: got %v (rejected %v), want %v", s, got, rej, want)
		}
	}
}

func TestPbCelTimestampCalendar(t *testing.T) {
	for _, s := range []string{
		"2001-01-31T00:00:00Z", "2001-02-28T00:00:00Z", "2001-03-31T00:00:00Z", "2001-04-30T00:00:00Z", "2001-05-31T00:00:00Z",
		"2001-06-30T00:00:00Z", "2001-07-31T00:00:00Z", "2001-08-31T00:00:00Z", "2001-09-30T00:00:00Z", "2001-10-31T00:00:00Z",
		"2001-11-30T00:00:00Z", "2001-12-31T00:00:00Z", "2004-02-29T00:00:00Z", "2000-02-29T00:00:00Z",
	} {
		if _, rej := pbkTs(s); rej {
			t.Errorf("%s was refused", s)
		}
	}
	for _, s := range []string{
		"2001-01-32T00:00:00Z", "2001-02-29T00:00:00Z", "2001-03-32T00:00:00Z", "2001-04-31T00:00:00Z", "2001-05-32T00:00:00Z",
		"2001-06-31T00:00:00Z", "2001-07-32T00:00:00Z", "2001-08-32T00:00:00Z", "2001-09-31T00:00:00Z", "2001-10-32T00:00:00Z",
		"2001-11-31T00:00:00Z", "2001-12-32T00:00:00Z", "1900-02-29T00:00:00Z", "2100-02-29T00:00:00Z", "2001-00-10T00:00:00Z",
		"2001-13-10T00:00:00Z", "2001-01-00T00:00:00Z",
	} {
		if _, rej := pbkTs(s); !rej {
			t.Errorf("%s was accepted", s)
		}
	}
}

func TestPbCelParseLimits(t *testing.T) {
	deep := strings.Repeat("[", 40) + "1" + strings.Repeat("]", 40)
	if r := ParseCel(deep); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("deep list: %v", r)
	}
	// a method call is one node: 65 terms of 3 nodes plus the joining operator are over the 256-node budget
	terms := make([]string, 65)
	for i := range terms {
		terms[i] = `s.startsWith("x")`
	}
	if r := ParseCel(strings.Join(terms, " || ")); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("many method calls: %v", r)
	}
}

func TestPbCelGlobLength(t *testing.T) {
	schema := map[string]any{"vars": map[string]any{"s": map[string]any{"path": "action.params.s", "type": "string"}}}
	fit := CelToCondition(`s.endsWith("`+strings.Repeat("*", 255)+`a")`, schema)
	if fit["ok"] != true {
		t.Errorf("a glob of 512 units was refused: %v", fit)
	}
	over := CelToCondition(`s.endsWith("`+strings.Repeat("*", 256)+`")`, schema)
	if over["ok"] == true || over["code"] != "too_complex" {
		t.Errorf("a glob of 513 units was accepted: %v", over)
	}
}

func TestCelConditionsToPcaRefusesANonObjectItem(t *testing.T) {
	if r, err := CelConditionsToPca([]any{"x"}, map[string]any{"vars": map[string]any{}}); err == nil || err.Error() != "item is not an object" {
		t.Errorf("got %v %v", r, err)
	}
}
