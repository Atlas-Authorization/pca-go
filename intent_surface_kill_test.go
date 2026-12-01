package pca

import (
	"testing"
)

func intentKillMap() map[string]any {
	return map[string]any{"v": jsNumber(1), "kind": "pca-intent-map", "intent_ref": nil,
		"metrics": map[string]any{"fidelity_est_ppm": jsNumber(5), "residual_risk_ppm": jsNumber(7)}}
}

func TestIntentSurfaceKillMapShape(t *testing.T) {
	d32 := B64u(make([]byte, 32))
	if bad := IntentMapShapeError(intentKillMap()); bad != "" {
		t.Fatal(bad)
	}
	mod := func(f func(m map[string]any)) map[string]any { m := intentKillMap(); f(m); return m }
	metrics := func(k string, v any) map[string]any {
		return mod(func(m map[string]any) { m["metrics"].(map[string]any)[k] = v })
	}
	const notMap = "not an intent map v1"
	const ref = "intent_ref must be null or canonical base64url (32 bytes)"
	const fid = "metrics.fidelity_est_ppm must be an integer in [0, 1e6]"
	const res = "metrics.residual_risk_ppm must be a non-negative integer"
	cases := []struct {
		m    any
		want string
	}{
		{"x", notMap}, {nil, notMap}, {[]any{}, notMap},
		{mod(func(m map[string]any) { m["v"] = jsNumber(2) }), notMap},
		{mod(func(m map[string]any) { m["v"] = "1" }), notMap},
		{mod(func(m map[string]any) { delete(m, "v") }), notMap},
		{mod(func(m map[string]any) { m["kind"] = "other" }), notMap},
		{mod(func(m map[string]any) { delete(m, "kind") }), notMap},
		{mod(func(m map[string]any) { delete(m, "intent_ref") }), ref},
		{mod(func(m map[string]any) { m["intent_ref"] = "abc" }), ref},
		{mod(func(m map[string]any) { m["intent_ref"] = 5.0 }), ref},
		{mod(func(m map[string]any) { m["intent_ref"] = d32 }), ""},
		{mod(func(m map[string]any) { delete(m, "metrics") }), "metrics must be an object"},
		{mod(func(m map[string]any) { m["metrics"] = []any{} }), "metrics must be an object"},
		{mod(func(m map[string]any) { m["metrics"] = nil }), "metrics must be an object"},
		{metrics("fidelity_est_ppm", jsNumber(-1)), fid},
		{metrics("fidelity_est_ppm", jsNumber(1000001)), fid},
		{metrics("fidelity_est_ppm", jsNumber(1.5)), fid},
		{metrics("fidelity_est_ppm", "5"), fid},
		{metrics("fidelity_est_ppm", nil), fid},
		{metrics("fidelity_est_ppm", jsNumber(0)), ""},
		{metrics("fidelity_est_ppm", jsNumber(1000000)), ""},
		{metrics("residual_risk_ppm", jsNumber(-1)), res},
		{metrics("residual_risk_ppm", jsNumber(1.5)), res},
		{metrics("residual_risk_ppm", "7"), res},
		{metrics("residual_risk_ppm", nil), res},
		{metrics("residual_risk_ppm", jsNumber(0)), ""},
		{metrics("residual_risk_ppm", jsNumber(5000000)), ""},
	}
	for i, c := range cases {
		if got := IntentMapShapeError(c.m); got != c.want {
			t.Fatalf("case %d: %q want %q", i, got, c.want)
		}
	}
}

func TestIntentSurfaceKillGoalV2(t *testing.T) {
	s, d := B64u(make([]byte, 32)), B64u([]byte("0123456789abcdef0123456789abcdef"))
	if IntentGoalV2("s", "d", false) != "pca-intent:v2:s:d" || IntentGoalV2("s", "d", true) != "pca-intent:v2c:s:d" {
		t.Fatal("IntentGoalV2")
	}
	gs, gd, ok := ParseIntentGoalV2("pca-intent:v2:" + s + ":" + d)
	if !ok || gs != s || gd != d {
		t.Fatalf("%q %q %v", gs, gd, ok)
	}
	for _, bad := range []string{
		"", "x", "pca-intent:v2c:" + s + ":" + d, "pca-intent:v2:" + s, "pca-intent:v2:" + s + ":" + d + ":" + d, "pca-intent:v2:" + s + ":",
		"pca-intent:v2::" + d, "pca-intent:v2:" + s + ":" + d[:42], "pca-intent:v2:" + s[:42] + ":" + d, "pca-intent:v2:abc:" + d, "pca-intent:v2:" + s + ":abc",
		"pca-intent:v2:" + s + d,
	} {
		if a, b, ok := ParseIntentGoalV2(bad); ok || a != "" || b != "" {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestIntentSurfaceKillRevocation(t *testing.T) {
	if DefaultRevocationMaxAgeS["payment"] != 60 || DefaultRevocationMaxAgeS["default"] != 300 || len(DefaultRevocationMaxAgeS) != 2 {
		t.Fatalf("%v", DefaultRevocationMaxAgeS)
	}
	if RevocationExposureEnd(100, 50) != 60150 || RevocationExposureEnd(100, 50, 7) != 157 || RevocationExposureEnd(100, 50, 0) != 150 || RevocationExposureEnd(100, 50, -7) != 143 {
		t.Fatal("RevocationExposureEnd")
	}
	d := B64u(make([]byte, 32))
	good := map[string]any{"goal_digest": d, "policy_digest": d}
	if !IsApprovedGoalRef(good) {
		t.Fatal("good ref")
	}
	for _, bad := range []any{nil, "x", []any{}, map[string]any{}, map[string]any{"goal_digest": d}, map[string]any{"policy_digest": d},
		map[string]any{"goal_digest": d, "policy_digest": d, "x": 1.0}, map[string]any{"goal_digest": "abc", "policy_digest": d},
		map[string]any{"goal_digest": d, "policy_digest": "abc"}, map[string]any{"goal_digest": d, "other": d}} {
		if IsApprovedGoalRef(bad) {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestIntentSurfaceKillSign(t *testing.T) {
	if _, err := SignIntentStatement(map[string]any{}, nil, nil); err == nil || err.Error() != "signIntentStatement: a key is required" {
		t.Fatalf("%v", err)
	}
	key, _ := KeyPairFromSeed(make([]byte, 32))
	if _, err := SignIntentStatement(map[string]any{"principal": "someone else"}, key, nil); err == nil || err.Error() != "signIntentStatement: principal key mismatch" {
		t.Fatalf("%v", err)
	}
	if _, err := SignIntentStatement(map[string]any{}, key, nil); err == nil {
		t.Fatalf("a statement without a body is refused: %v", err)
	}
}

func TestIntentSurfaceKillDecideBinding(t *testing.T) {
	r := DecideIntentBinding(nil, map[string]any{}, &IntentPolicy{}, "", "")
	if r["status"] != "absent" {
		t.Fatalf("%v", r)
	}
	r = DecideIntentBinding(nil, map[string]any{}, &IntentPolicy{Require: true}, "", "")
	if r["status"] != "fail" || r["reason"] == "intent binding error (fail closed)" || r["reason"] == "" {
		t.Fatalf("%v", r)
	}
}
