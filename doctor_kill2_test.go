package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

const k13xDate = "Sun, 06 Nov 1994 08:49:37 GMT"
const k13xDateMs = 784111777000.0

// k13xClock runs the clock check with a fixed Date header and a scripted clock (one value per now() call).
func k13xClock(clock map[string]any, nows []float64) map[string]any {
	fetch := func(u, method string, headers map[string]string, timeoutMs float64) (*DoctorResponse, error) {
		return &DoctorResponse{Headers: map[string]string{"date": k13xDate}}, nil
	}
	i := 0
	now := func() float64 { v := nows[i]; i++; return v }
	return DoctorCheckClock(map[string]any{"url": "https://dep.example", "clock": clock}, fetch, now)
}

func k13xLocalRef(extra map[string]any) map[string]any {
	c := map[string]any{"referenceUrl": "local"}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func TestK13xClockThresholdBoundaries(t *testing.T) {
	// |skew| exactly at the warning level is a pass
	tm := k13xDateMs + 500 - 25000
	r := k13xClock(k13xLocalRef(map[string]any{"maxSkewMs": jsNumber(100000), "warnFraction": jsNumber(0.25)}), []float64{tm, tm})
	if r["status"] != "pass" {
		t.Fatalf("skew == warnAt: %v", r)
	}
	// the favourable end of the interval exactly at the limit is a pass too (warnAt equals the limit here)
	tm = k13xDateMs + 500 - 99500
	r = k13xClock(k13xLocalRef(map[string]any{"maxSkewMs": jsNumber(100000), "warnFraction": jsNumber(1)}), []float64{tm, tm})
	if r["status"] != "pass" {
		t.Fatalf("upper == maxSkew: %v", r)
	}
}

func TestK13xClockUnmeasurableFails(t *testing.T) {
	tm := k13xDateMs + 500
	r := k13xClock(k13xLocalRef(map[string]any{"warnFraction": "abc"}), []float64{tm, tm})
	if r["status"] != "fail" {
		t.Fatalf("NaN warn fraction: %v", r)
	}
	r = k13xClock(k13xLocalRef(map[string]any{"maxSkewMs": "abc"}), []float64{tm, tm})
	if r["status"] != "fail" {
		t.Fatalf("NaN limit: %v", r)
	}
	r = k13xClock(k13xLocalRef(nil), []float64{math.NaN(), math.NaN()})
	if r["status"] != "fail" {
		t.Fatalf("NaN clock reading: %v", r)
	}
	r = k13xClock(k13xLocalRef(nil), []float64{tm, tm})
	if r["status"] != "pass" {
		t.Fatalf("a measurable zero skew passes: %v", r)
	}
	// the lower bound is finite (0) but the upper bound overflows: still unmeasurable
	big := 1.78e308
	r = k13xClock(map[string]any{"referenceUrl": "https://ref.example"}, []float64{-big, 0, 0, big})
	if r["status"] != "fail" {
		t.Fatalf("overflowing upper bound: %v", r)
	}
}

func TestK13xProbeFetchErrorIsAWarning(t *testing.T) {
	fetch := func(u, method string, headers map[string]string, timeoutMs float64) (*DoctorResponse, error) {
		return nil, errors.New("k13x boom")
	}
	r, err := DoctorCheckProxyProbe(map[string]any{"url": "https://dep.example"}, fetch, func() float64 { return 0.5 })
	if err != nil || r["status"] != "warn" || !strings.Contains(r["detail"].(string), "probe request to") || !strings.Contains(r["detail"].(string), "k13x boom") {
		t.Fatalf("%v %v", r, err)
	}
}

func TestK13xProbeRefusesAnUnparseablePath(t *testing.T) {
	fetch := func(u, method string, headers map[string]string, timeoutMs float64) (*DoctorResponse, error) {
		return &DoctorResponse{Headers: map[string]string{}}, nil
	}
	cfg := map[string]any{"url": "https://dep.example", "proxy": map[string]any{"probePath": "%zz"}}
	_, err := DoctorCheckProxyProbe(cfg, fetch, func() float64 { return 0.5 })
	if err == nil || err.Error() != "Invalid URL" {
		t.Fatalf("%v", err)
	}
}

type k13xProbeCall struct {
	cv     map[string]any
	amount float64
}

func k13xRootCaveats(failAt int) ([]k13xProbeCall, map[string]any) {
	var calls []k13xProbeCall
	pca := &DoctorPca{Version: DoctorRootCaveatMinVersion, Path: "p", Probe: func(cv map[string]any, amount float64) (any, error) {
		calls = append(calls, k13xProbeCall{cv, amount})
		if len(calls) == failAt {
			return nil, errors.New("k13x probe down")
		}
		allowed := false
		if cv["type"] == "max_spend" {
			usd, _ := jsNum(cv["usd"])
			allowed = amount <= usd
		}
		return map[string]any{"allowed": allowed, "reasons": []any{}}, nil
	}}
	res := DoctorCheckRootCaveats(map[string]any{}, func(*string) (*DoctorPca, error) { return pca, nil })
	return calls, res
}

func TestK13xRootCaveatProbeSequence(t *testing.T) {
	calls, res := k13xRootCaveats(0)
	if res["status"] != "pass" || len(calls) != 3 {
		t.Fatalf("%v calls %d", res, len(calls))
	}
	want := []float64{150, 50, 50}
	for i, c := range calls {
		if c.amount != want[i] {
			t.Fatalf("call %d amount %v, want %v", i, c.amount, want[i])
		}
	}
	for i := 0; i < 2; i++ {
		if calls[i].cv["type"] != "max_spend" || calls[i].cv["usd"] != jsNumber(100) {
			t.Fatalf("call %d caveat %v", i, calls[i].cv)
		}
	}
	if calls[2].cv["type"] != "pca-doctor-unknown-caveat" {
		t.Fatalf("third caveat %v", calls[2].cv)
	}
}

func TestK13xRootCaveatProbeStopsAtTheFirstFailure(t *testing.T) {
	calls, res := k13xRootCaveats(1)
	if res["status"] != "fail" || len(calls) != 1 || !strings.Contains(res["detail"].(string), "k13x probe down") {
		t.Fatalf("%v calls %d", res, len(calls))
	}
	calls, res = k13xRootCaveats(2)
	if res["status"] != "fail" || len(calls) != 2 || !strings.Contains(res["detail"].(string), "k13x probe down") {
		t.Fatalf("%v calls %d", res, len(calls))
	}
}

func TestK13xRunScrubsEightLevelsDown(t *testing.T) {
	inner := map[string]any{"k": "password=x"}
	var nested any = inner
	for i := 0; i < 7; i++ {
		nested = map[string]any{"a": nested}
	}
	row := map[string]any{"id": "store.k13x", "status": "pass", "detail": "d", "a": nested}
	cfg := map[string]any{"store": map[string]any{"adapter": "x"}}
	res := DoctorRun(cfg, []string{"store"}, DoctorDeps{Store: func(any) ([]map[string]any, error) { return []map[string]any{row}, nil }})
	if len(res) != 1 {
		t.Fatalf("%v", res)
	}
	var cur any = res[0]["a"]
	for i := 0; i < 7; i++ {
		cur = cur.(map[string]any)["a"]
	}
	if got := cur.(map[string]any)["k"]; got != "password=[redacted]" {
		t.Fatalf("a secret at depth 8 must be scrubbed: %v", got)
	}
}
