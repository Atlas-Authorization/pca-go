package pca

import (
	"strings"
	"testing"
)

func TestKillFwPeriodTracksTheEarliestAndLatest(t *testing.T) {
	ev := func(n int) any { return map[string]any{"at": xpInt(n)} }
	p := cmpFwPeriod([]any{ev(5), ev(3), ev(9), ev(4)})
	from, _ := jsNum(p["from"])
	to, _ := jsNum(p["to"])
	if from != 3 || to != 9 {
		t.Fatalf("period %v..%v, want 3..9", from, to)
	}
}

func TestKillFwMarkdownGeneratedAtBooleans(t *testing.T) {
	for _, c := range []struct {
		gen  any
		want string
	}{{nil, "1970-01-01T00:00:00.000Z"}, {false, "1970-01-01T00:00:00.000Z"}, {true, "1970-01-01T00:00:00.001Z"}} {
		md, err := ComplianceFrameworkReportToMarkdown(map[string]any{"summary": map[string]any{}, "controls": []any{}, "generatedAt": c.gen, "framework": "soc2", "pass": true})
		if err != nil || !strings.Contains(md, "Generated "+c.want+" ") {
			t.Fatalf("%v: %q %v", c.gen, md, err)
		}
	}
}
