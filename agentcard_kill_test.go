package pca

import (
	"math"
	"testing"
)

func TestAgentcardDateParseKill(t *testing.T) {
	good := map[string]float64{
		"1970-01-01T00:00:00Z":        0,
		"1970":                        0,
		"2000-03-01":                  951868800000,
		"2000-02-29T12:34:56.789Z":    951827696789,
		"2000-02-29T12:34:56.7Z":      951827696700,
		"1969-12-31T23:59:59Z":        -1000,
		"2024-01-01T24:00:00Z":        1704153600000,
		"2021-06-15T10:00:00+05:30":   1623731400000,
		"2021-06-15T10:00:00-05:30":   1623771000000,
		"2021-06-15T10:00:00+23:59":   1623731400000 + 330*60000 - (23*60+59)*60000,
		"-000001-01-01":               -62198755200000,
		"-000001-03-01":               -62193657600000,
		"-000400-03-01":               -74784816000000,
		"-000401-03-01":               -74816438400000,
		"0000-01-01":                  -62167219200000,
		"0000-03-01":                  -62162035200000,
		"2100-03-01":                  4107542400000,
		"1900-03-01":                  -2203891200000,
		"1600-03-01":                  -11670912000000,
		"+275760-09-13T00:00:00.000Z": 8640000000000000,
		"-271821-04-20T00:00:00Z":     -8640000000000000,
		"+010000-01-01":               253402300800000,
		"9999-12-31T23:59:59.999Z":    253402300799999,
		"2001-12-31T23:59:59Z":        1009843199000,
		"2001-01-31":                  980899200000,
		"2001-12-01T00:00":            1007164800000,
		"2001-12-01T00:59:00Z":        1007164800000 + 59*60000,
	}
	for in, want := range good {
		got, ok := agentcardDateParse(in)
		if !ok || got != want {
			t.Errorf("%q: got (%v,%v) want (%v,true)", in, got, ok, want)
		}
	}
	bad := []string{
		"", "x", "-000000-01-01", "2000-00-01", "2000-13-01", "2000-01-00", "2000-01-32",
		"2000-01-01T24:00:01Z", "2000-01-01T24:01:00Z", "2000-01-01T24:00:00.001Z", "2000-01-01T25:00:00Z",
		"2000-01-01T00:60:00Z", "2000-01-01T00:00:60Z", "2000-01-01T00:00:00+24:00", "2000-01-01T00:00:00+00:60",
		"2000-01-01T00:00:00+23:60", "+275760-09-13T00:00:00.001Z", "-271821-04-19T23:59:59.999Z",
		"2000-01-01T00:00:00+99:99",
	}
	for _, in := range bad {
		if got, ok := agentcardDateParse(in); ok || got != 0 {
			t.Errorf("%q: got (%v,%v) want refusal", in, got, ok)
		}
	}
	if got, ok := agentcardDateParse(5); ok || got != 0 {
		t.Errorf("non-string accepted")
	}
}

func TestAgentcardISOKill(t *testing.T) {
	cases := map[float64]string{
		0:               "1970-01-01T00:00:00.000Z",
		1.9:             "1970-01-01T00:00:00.001Z",
		-1.5:            "1969-12-31T23:59:59.999Z",
		8.64e15:         "+275760-09-13T00:00:00.000Z",
		-8.64e15:        "-271821-04-20T00:00:00.000Z",
		-62198755200000: "-000001-01-01T00:00:00.000Z",
		-62167219200000: "0000-01-01T00:00:00.000Z",
		253402300800000: "+010000-01-01T00:00:00.000Z",
		253402300799999: "9999-12-31T23:59:59.999Z",
		951827696789:    "2000-02-29T12:34:56.789Z",
	}
	for in, want := range cases {
		got, err := agentcardISO(in)
		if err != nil || got != want {
			t.Errorf("%v: got (%q,%v) want %q", in, got, err, want)
		}
	}
	for _, in := range []float64{8640000000000001, -8640000000000001} {
		if _, err := agentcardISO(in); err == nil || err.Error() != "Invalid time value" {
			t.Errorf("%v: err %v", in, err)
		}
	}
	nan := 0.0
	nan = nan / nan
	if _, err := agentcardISO(nan); err == nil {
		t.Errorf("NaN accepted")
	}
}

func agentcardKillKey() map[string]any {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "d": b64.EncodeToString(seed)}
}

func TestAgentcardPresentAlgKill(t *testing.T) {
	m := map[string]any{"a": nil, "b": 1}
	if agentcardPresent(m, "a") || agentcardPresent(m, "z") || !agentcardPresent(m, "b") {
		t.Fatal("agentcardPresent")
	}
	if a, err := agentcardAlg(map[string]any{}); a != AgentCardDefaultAlg || err != nil {
		t.Fatal("default alg", a, err)
	}
	if a, err := agentcardAlg(map[string]any{"alg": nil}); a != AgentCardDefaultAlg || err != nil {
		t.Fatal("null alg", a, err)
	}
	if a, err := agentcardAlg(map[string]any{"alg": "ES256"}); a != "ES256" || err != nil {
		t.Fatal("alg", a, err)
	}
	if a, err := agentcardAlg(map[string]any{"alg": 5}); a != "" || err == nil || err.Error() != "alg must be a string" {
		t.Fatal("bad alg", a, err)
	}
}

func TestAgentCardJCSKill(t *testing.T) {
	nest := func(n int, arr bool) any {
		var v any = "x"
		for i := 0; i < n; i++ {
			if arr {
				v = []any{v}
			} else {
				v = map[string]any{"a": v}
			}
		}
		return v
	}
	for _, arr := range []bool{true, false} {
		if _, err := AgentCardJCS(nest(64, arr)); err != nil {
			t.Fatalf("64 deep (arr=%v) refused: %v", arr, err)
		}
		if _, err := AgentCardJCS(nest(65, arr)); err == nil || err.Error() != "jcs: nesting too deep" {
			t.Fatalf("65 deep (arr=%v): %v", arr, err)
		}
	}
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if _, err := AgentCardJCS(f); err == nil || err.Error() != "jcs: non-finite number" {
			t.Fatalf("%v: %v", f, err)
		}
	}
	if b, err := AgentCardJCS(map[string]any{"b": []any{1.0, nil, true, false}, "a": "x"}); err != nil || string(b) != `{"a":"x","b":[1,null,true,false]}` {
		t.Fatal(string(b), err)
	}
}

func TestAgentCardValidate1StrArrayKill(t *testing.T) {
	card := map[string]any{
		"name": "n", "description": "d", "version": "1",
		"supportedInterfaces": []any{map[string]any{"url": "u", "protocolBinding": "b", "protocolVersion": "1"}},
		"capabilities":        map[string]any{},
		"defaultInputModes":   []any{"a"},
		"defaultOutputModes":  []any{"a"},
		"skills":              []any{map[string]any{"id": "i", "name": "n", "description": "d", "tags": []any{}}},
	}
	if p := AgentCardValidate1(card); len(p) != 0 {
		t.Fatalf("valid card: %v", p)
	}
	for _, bad := range []any{[]any{"a", 1}, []any{1, "a"}, []any{1}, "x"} {
		card["defaultInputModes"] = bad
		p := AgentCardValidate1(card)
		if len(p) != 1 || p[0] != "$.defaultInputModes: must be an array of strings" {
			t.Fatalf("%v: %v", bad, p)
		}
	}
	card["defaultInputModes"] = []any{}
	p := AgentCardValidate1(card)
	if len(p) != 1 || p[0] != "$.defaultInputModes: must not be empty" {
		t.Fatalf("empty: %v", p)
	}
	card["defaultInputModes"] = []any{"a"}
	card["skills"].([]any)[0].(map[string]any)["tags"] = []any{1}
	if p := AgentCardValidate1(card); len(p) != 1 || p[0] != "$.skills[0].tags: must be an array of strings" {
		t.Fatalf("tags: %v", p)
	}
}

func TestAgentcardSignVerifyKill(t *testing.T) {
	key := agentcardKillKey()
	payload := []byte(`{"a":1}`)
	r, reason := agentcardResolve(map[string]any{"key": key})
	if r == nil || reason != "" {
		t.Fatal("resolve", reason)
	}
	for _, standard := range []bool{true, false} {
		sig, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, "k1", true, nil, standard)
		if err != nil {
			t.Fatal(err)
		}
		h, why, err := agentcardVerifyDetached(payload, sig, r)
		if err != nil || why != "" || h["alg"] != AgentCardDefaultAlg || h["kid"] != "k1" {
			t.Fatalf("std=%v: %v %q %v", standard, h, why, err)
		}
		if standard != (h["typ"] == "JOSE") {
			t.Fatalf("std=%v header %v", standard, h)
		}
		if _, why, _ := agentcardVerifyDetached([]byte(`{"a":2}`), sig, r); why != "signature verification failed" {
			t.Fatalf("tampered: %q", why)
		}
		if _, why, _ := agentcardVerifyDetached(payload, map[string]any{"protected": sig["protected"]}, r); why != "signature is malformed" {
			t.Fatalf("no signature: %q", why)
		}
		if _, why, _ := agentcardVerifyDetached(payload, map[string]any{"signature": sig["signature"]}, r); why != "signature is malformed" {
			t.Fatalf("no protected: %q", why)
		}
	}
	// no kid member
	if sig, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, nil, false, nil, true); err != nil {
		t.Fatal(err)
	} else if h, why, _ := agentcardVerifyDetached(payload, sig, r); why != "" || h["kid"] != nil {
		t.Fatal(h, why)
	}
	if _, _, err := agentcardVerifyDetached(payload, nil, r); err == nil || err.Error() != "Cannot read properties of null (reading 'protected')" {
		t.Fatal(err)
	}
	if _, why, _ := agentcardVerifyDetached(payload, "x", r); why != "signature is malformed" {
		t.Fatal(why)
	}
	// crit / b64 header refusals
	cases := []struct {
		members []string
		std     bool
		want    string
	}{
		{[]string{`"crit":["foo"]`}, true, "Extension Header Parameter is not recognized"},
		{[]string{`"crit":["b64","foo"]`}, true, "Extension Header Parameter is not recognized"},
		{[]string{`"crit":[]`}, true, `"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present`},
		{[]string{`"crit":"b64"`}, true, `"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present`},
		{[]string{`"crit":["b64"]`}, true, `The "b64" (base64url-encode payload) Header Parameter must be a boolean`},
		{[]string{`"b64":false`}, true, "JWS Payload must be a string"},
	}
	for _, c := range cases {
		sig, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, nil, false, c.members, c.std)
		if err != nil {
			t.Fatal(err)
		}
		if _, why, _ := agentcardVerifyDetached(payload, sig, r); why != c.want {
			t.Fatalf("%v: got %q", c.members, why)
		}
	}
	// the unencoded-payload form (b64:false + crit) round-trips
	if sig, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, nil, false, nil, false); err == nil {
		if h, why, _ := agentcardVerifyDetached(payload, sig, r); why != "" || h["b64"] != false {
			t.Fatal(h, why)
		}
	}
	// sign refusals
	if _, err := agentcardSignDetached(payload, "k", AgentCardDefaultAlg, nil, false, nil, true); err == nil || err.Error() != "the signing key must be a private JWK" {
		t.Fatal(err)
	}
	if _, err := agentcardSignDetached(payload, key, "ES256", nil, false, nil, true); err == nil {
		t.Fatal("alg accepted")
	}
	pub := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
	if _, err := agentcardSignDetached(payload, pub, AgentCardDefaultAlg, nil, false, nil, true); err == nil {
		t.Fatal("public key signed")
	}
	if _, err := agentcardSignDetached(payload, map[string]any{"kty": "OKP", "crv": "Ed25519", "d": b64.EncodeToString([]byte("short"))}, AgentCardDefaultAlg, nil, false, nil, true); err == nil {
		t.Fatal("short seed signed")
	}
}

func TestAgentcardResolveImportKill(t *testing.T) {
	if r, why := agentcardResolve(map[string]any{}); r != nil || why != "no verification key or JWKS supplied" {
		t.Fatal(r, why)
	}
	for _, k := range []any{map[string]any{"x": 1}, "str", nil} {
		r, why := agentcardResolve(map[string]any{"key": k})
		if r == nil || !r.dead || why != "" {
			t.Fatalf("%v: %v %q", k, r, why)
		}
	}
	if r, why := agentcardResolve(map[string]any{"key": map[string]any{"kty": "oct"}}); r != nil || why != `could not resolve verification key: missing "k"` {
		t.Fatal(r, why)
	}
	if _, err := agentcardImportKey(map[string]any{"kty": "foo"}); err == nil || err.Error() != `Unsupported "kty" (Key Type) Parameter value` {
		t.Fatal(err)
	}
	if _, err := agentcardImportKey(map[string]any{"kty": "oct", "k": ""}); err == nil || err.Error() != `missing "k"` {
		t.Fatal(err)
	}
	k, err := agentcardImportKey(map[string]any{"kty": "oct", "k": b64.EncodeToString([]byte("secret"))})
	if err != nil || k.Kty != "oct" || string(k.HMAC) != "secret" {
		t.Fatal(k, err)
	}
	if _, err := agentcardImportKey(map[string]any{"kty": "OKP", "crv": "Ed25519", "d": b64.EncodeToString([]byte("short"))}); err == nil || err.Error() != "invalid Ed25519 private key" {
		t.Fatal(err)
	}
	k, err = agentcardImportKey(agentcardKillKey())
	if err != nil || k.Crv != "Ed25519" || len(k.Ed25519) != 32 {
		t.Fatal(k, err)
	}
}
