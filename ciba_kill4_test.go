package pca

import (
	"strings"
	"testing"
)

func TestP1xCibaPayeeRefusalsReturnNothing(t *testing.T) {
	for _, tc := range []struct{ name, in, msg string }{
		{"quote", `a"b`, "quote or backslash"},
		{"backslash", `a\b`, "quote or backslash"},
		{"too long", strings.Repeat("a", cibaMaxPayeeChars+1), "refusing to truncate"},
		{"forged clause", "because you asked", "approval-explanation clause"},
		{"combining mark", "q̇", "combining marks"},
		{"fullwidth", "Ａ", "compatibility/fullwidth"},
		{"mixed scripts", "a ж", "mixes writing systems"},
	} {
		got, err := cibaPayeeText(tc.in)
		if err == nil || got != "" || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: %q %v", tc.name, got, err)
		}
	}
	if got, err := cibaPayeeText(strings.Repeat("a", cibaMaxPayeeChars)); err != nil || got != strings.Repeat("a", cibaMaxPayeeChars) {
		t.Errorf("a payee of exactly the maximum length is shown: %q %v", got, err)
	}
	if got, err := cibaPayeeText("Acme Corp"); err != nil || got != "Acme Corp" {
		t.Errorf("a plain payee: %q %v", got, err)
	}
}

func TestP1xCibaScriptsCountsPastANonLetter(t *testing.T) {
	if n := cibaScripts("a ж"); n != 2 {
		t.Fatalf("a latin and a cyrillic letter are two scripts even across a space: %d", n)
	}
	if n := cibaScripts("a1b"); n != 1 {
		t.Fatalf("one script: %d", n)
	}
}

func TestP1xCibaASCIIFormKeepsScanningAfterAPrintableWord(t *testing.T) {
	if got := CibaASCIIForm("ABC ü"); got != "ABC xn--tda" {
		t.Fatalf("got %q", got)
	}
	// the tilde is the last printable ASCII character and stays as written; DEL is escaped
	if got := CibaASCIIForm("ü~"); got != `\u{fc}~` {
		t.Fatalf("tilde: %q", got)
	}
	if got := CibaASCIIForm("ü\x7f"); got != `\u{fc}\u{7f}` {
		t.Fatalf("DEL: %q", got)
	}
}
