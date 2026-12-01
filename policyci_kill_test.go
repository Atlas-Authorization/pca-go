package pca

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyCiKillFlagNumber(t *testing.T) {
	num := func(s string) (float64, bool) { return pciFlagNumber(map[string]any{"k": s}, "k") }
	for _, c := range []struct {
		in   string
		want float64
	}{
		{"0x10", 16}, {"0o17", 15}, {"0b101", 5}, {" 12 ", 12}, {".5", 0.5}, {"-3", -3}, {"1e3", 1000},
	} {
		if got, ok := num(c.in); !ok || got != c.want {
			t.Errorf("%q: %v %v", c.in, got, ok)
		}
	}
	for _, in := range []string{"", "  ", "abc", "1e999", "-1e999", "0x", "12px"} {
		if got, ok := num(in); ok || got != 0 {
			t.Errorf("%q must not be a number: %v %v", in, got, ok)
		}
	}
	if _, ok := pciFlagNumber(map[string]any{}, "k"); ok {
		t.Error("an absent flag is not a number")
	}
	// literals past 64 bits go through the digit-by-digit path
	for _, c := range []struct {
		in   string
		want float64
	}{
		{"0x" + strings.Repeat("f", 17), math.Pow(2, 68)},
		{"0b" + strings.Repeat("1", 65), math.Pow(2, 65)},
		{"0o" + strings.Repeat("7", 22), math.Pow(2, 66)},
	} {
		got, ok := num(c.in)
		if !ok || math.Abs(got/c.want-1) > 1e-9 {
			t.Errorf("%q: %v %v, want about %v", c.in, got, ok, c.want)
		}
	}
}

func TestPolicyCiKillReadJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.json"), []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, reason, ok := pciReadJSON(dir, "ok.json")
	if !ok || reason != "" || doc == nil {
		t.Errorf("a readable file: %v %q %v", doc, reason, ok)
	}
	doc, reason, ok = pciReadJSON(dir, "missing.json")
	if ok || doc != nil || !strings.HasPrefix(reason, "missing.json: ENOENT") {
		t.Errorf("a missing file: %v %q %v", doc, reason, ok)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, reason, ok = pciReadJSON(dir, "bad.json"); ok || !strings.HasPrefix(reason, "bad.json: ") {
		t.Errorf("invalid JSON: %q %v", reason, ok)
	}
}

func TestPolicyCiKillGithubNullWhere(t *testing.T) {
	res := []any{map[string]any{"label": "p.json", "findings": []any{
		map[string]any{"rule": "r1", "severity": "warn", "message": "m1", "where": nil},
		map[string]any{"rule": "r2", "severity": "error", "message": "m2", "where": "w2"},
		map[string]any{"rule": "r3", "severity": "info", "message": "m3"},
	}}}
	var out []string
	pciPrintGithub(res, func(s string) { out = append(out, s) })
	want := []string{"::warning file=p.json,title=r1::m1", "::error file=p.json,title=r2::w2: m2", "::notice file=p.json,title=r3::m3"}
	if strings.Join(out, "\n") != strings.Join(want, "\n") {
		t.Errorf("%q", out)
	}
}
