package pca

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The civil-date arithmetic agrees with the standard library across many years and every month.
func TestP5xCelTimestampMatchesStdlib(t *testing.T) {
	for y := 1400; y <= 2600; y += 3 {
		for m := 1; m <= 12; m++ {
			for _, d := range []int{1, 15, 28} {
				s := fmt.Sprintf("%04d-%02d-%02dT13:47:29.123Z", y, m, d)
				want := float64(time.Date(y, time.Month(m), d, 13, 47, 29, 123000000, time.UTC).UnixMilli())
				if got, rej := pbkTs(s); rej || got != want {
					t.Fatalf("%s: got %v (rejected %v), want %v", s, got, rej, want)
				}
			}
		}
	}
	for _, y := range []int{1596, 1597, 1598, 1599, 1600, 1996, 1997, 1999, 2000, 2399, 2400} {
		for m := 1; m <= 12; m++ {
			s := fmt.Sprintf("%04d-%02d-28T01:02:03Z", y, m)
			want := float64(time.Date(y, time.Month(m), 28, 1, 2, 3, 0, time.UTC).UnixMilli())
			if got, rej := pbkTs(s); rej || got != want {
				t.Fatalf("%s: got %v (rejected %v), want %v", s, got, rej, want)
			}
		}
	}
}

func TestP5xCelTimestampTimeFieldLimits(t *testing.T) {
	for _, s := range []string{"2001-01-01T00:60:00Z", "2001-01-01T00:00:60Z", "2001-01-01T24:00:00Z"} {
		if _, rej := pbkTs(s); !rej {
			t.Errorf("%s was accepted", s)
		}
	}
	for _, s := range []string{"2001-01-01T23:59:59Z", "2001-01-01T00:59:00Z", "2001-01-01T00:00:59Z"} {
		if _, rej := pbkTs(s); rej {
			t.Errorf("%s was refused", s)
		}
	}
}

// A second argument is parsed one level deeper than its call.
func TestP5xCelSecondArgumentDepth(t *testing.T) {
	mk := func(k int) string {
		return `s.contains("a", ` + strings.Repeat("(", k) + "1" + strings.Repeat(")", k) + ")"
	}
	if r := ParseCel(mk(31)); r["ok"] == true || r["code"] != "syntax" {
		t.Errorf("31 levels: %v", r)
	}
	if r := ParseCel(mk(32)); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("32 levels: %v", r)
	}
}

// Booleans, lists and has() each count as a node against the 256-node budget.
func TestP5xCelNodeBudgetCountsLeaves(t *testing.T) {
	tail := strings.Repeat(" || a", 128)
	if r := ParseCel("[]" + tail); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("list: %v", r)
	}
	if r := ParseCel("true" + tail); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("bool: %v", r)
	}
	if r := ParseCel("!has(a)" + strings.Repeat(" || a", 127)); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("has: %v", r)
	}
	if r := ParseCel("[]" + strings.Repeat(" || a", 127)); r["ok"] != true {
		t.Errorf("255 nodes: %v", r)
	}
}

func TestP5xCelExpressionLengthLimit(t *testing.T) {
	if r := ParseCel(strings.Repeat(" ", 4095) + "a"); r["ok"] != true {
		t.Errorf("4096 units: %v", r)
	}
	if r := ParseCel(strings.Repeat(" ", 4096) + "a"); r["ok"] == true || r["code"] != "too_complex" {
		t.Errorf("4097 units: %v", r)
	}
}

func TestP5xCelEmptyMethodLiteralRefused(t *testing.T) {
	schema := map[string]any{"vars": map[string]any{"s": map[string]any{"path": "action.params.s", "type": "string"}}}
	for _, fn := range []string{"startsWith", "endsWith", "contains"} {
		r := CelToCondition(`s.`+fn+`("")`, schema)
		if r["ok"] == true || r["code"] != "unsupported" {
			t.Errorf("%s: %v", fn, r)
		}
	}
}
