package pca

import (
	"strings"
	"testing"
)

func TestRimXMLTooDeepScan(t *testing.T) {
	open := func(n int) string { return strings.Repeat("<a>", n) }
	for _, c := range []struct {
		name string
		xml  string
		want bool
	}{
		{"64 deep", open(64), false},
		{"65 deep", open(65), true},
		{"closed then reopened", open(64) + strings.Repeat("</a>", 64) + open(64), false},
		{"trailing > after the last tag", open(64) + ">", false},
		{"empty comment", "<!---->" + open(65), true},
		{"unterminated comment ends the scan", "<!--" + open(65), false},
		{"not a comment end", "<!-->" + open(65), false},
		{"empty cdata", "<![CDATA[]]>" + open(65), true},
		{"cdata hides tags", "<![CDATA[" + open(65) + "]]>", false},
		{"unterminated cdata ends the scan", "<![CDATA[" + open(65), false},
		{"empty pi", "<??>" + open(65), true},
		{"not a pi end", "<?>" + open(65), false},
		{"unterminated pi ends the scan", "<?" + open(65), false},
		{"quoted slash gt does not self-close", strings.Repeat(`<a b="/>">`, 65), true},
		{"quote closes", strings.Repeat(`<a b="x">`, 65), true},
	} {
		if got := rimXMLTooDeep(c.xml); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
