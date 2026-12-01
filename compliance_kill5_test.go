package pca

import (
	"math"
	"strings"
	"testing"
	"time"
)

func p3xCmpEvent(t *testing.T, inp map[string]any) map[string]any {
	t.Helper()
	ev, err := ComplianceToAuditEvent(inp)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func p3xCmpPcactn() map[string]any {
	return map[string]any{"action": map[string]any{"verb": "v", "resource": "r"}}
}

func TestP3xCmpIsoStringRefusesWhatJavaScriptRefuses(t *testing.T) {
	for _, bad := range []any{"x", math.NaN(), math.Inf(1), math.Inf(-1), 8.64e15 + 2, -8.64e15 - 2} {
		if err := xpTry(func() { cmpIsoString(bad) }); err == nil {
			t.Errorf("cmpIsoString(%v) must be an invalid time", bad)
		}
	}
	if got := cmpIsoString(8.64e15); got != "+275760-09-13T00:00:00.000Z" {
		t.Errorf("the latest time: %q", got)
	}
	if got := cmpIsoString(-8.64e15); got != "-271821-04-20T00:00:00.000Z" {
		t.Errorf("the earliest time: %q", got)
	}
}

func TestP3xComplianceDescribeCaveatShowsAtMostEightMembers(t *testing.T) {
	m := map[string]any{"type": "custom"}
	for _, k := range []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9"} {
		m[k] = "v"
	}
	got := ComplianceDescribeCaveat(m)
	if !strings.Contains(got, "a8=") || strings.Contains(got, "a9=") || !strings.HasPrefix(got, "custom(") {
		t.Fatalf("%q", got)
	}
}

func TestP3xComplianceAuditEventAndReportDefaultToTheClock(t *testing.T) {
	before := float64(time.Now().UnixMilli())
	inRange := func(ts any) bool {
		f, ok := jsNum(ts.(map[string]any)["epochMs"])
		return ok && f >= before && f <= before+60000
	}
	ev := p3xCmpEvent(t, map[string]any{"pcactn": p3xCmpPcactn()})
	if !inRange(ev["recordedAt"]) {
		t.Fatalf("recordedAt %v", ev["recordedAt"])
	}
	rep, err := ComplianceToReport([]any{}, map[string]any{"framework": "soc2"})
	if err != nil {
		t.Fatal(err)
	}
	if !inRange(rep["generatedAt"]) {
		t.Fatalf("generatedAt %v", rep["generatedAt"])
	}
}

func TestP3xCmpComputeStatsSkipsAFalsyEventAndReadsTheNext(t *testing.T) {
	ev := p3xCmpEvent(t, map[string]any{"pcactn": p3xCmpPcactn(), "now": 1000.0})
	s := cmpComputeStats([]any{nil, ev})
	if s.total != 2 || s.denied != 1 || s.allowed != 0 {
		t.Fatalf("stats %+v", s)
	}
}

func TestP3xComplianceNarrowingNeedsADepthOfOne(t *testing.T) {
	if r := cmpEvaluateControl("soc2:CC6.3", cmpStats{maxDepth: xpInt(1)}); r.status != "satisfied" {
		t.Fatalf("a one-hop attenuation narrows access: %+v", r)
	}
	if r := cmpEvaluateControl("soc2:CC6.3", cmpStats{maxDepth: xpInt(0)}); r.status != "partial" || len(r.findings) != 1 {
		t.Fatalf("no hop and no denial is partial: %+v", r)
	}
}
