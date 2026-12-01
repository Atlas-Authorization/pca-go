package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

func p3xJwtPayload(t *testing.T, jwt string) map[string]any {
	t.Helper()
	seg := strings.Split(jwt, ".")
	if len(seg) != 3 {
		t.Fatalf("not a compact JWS: %q", jwt)
	}
	b, err := base64.RawURLEncoding.DecodeString(seg[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestP3xSdjwtSaltIsSixteenRandomBytes(t *testing.T) {
	sd, err := IssuePcaSdJwt(l7sdPc(), SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err != nil {
		t.Fatal(err)
	}
	segs := strings.Split(sd, "~")
	if len(segs) < 3 {
		t.Fatalf("no disclosures: %q", sd)
	}
	raw, err := base64.RawURLEncoding.DecodeString(segs[1])
	if err != nil {
		t.Fatal(err)
	}
	var parts []any
	if err := json.Unmarshal(raw, &parts); err != nil {
		t.Fatal(err)
	}
	salt, _ := parts[0].(string)
	if len(salt) != 22 {
		t.Fatalf("salt %q is %d characters, want 22 (16 bytes)", salt, len(salt))
	}
}

func TestP3xSdjwtIssueRefusalsAreExactAndTokenless(t *testing.T) {
	mod := func(f func(pc map[string]any)) map[string]any {
		pc := l7sdPc()
		f(pc)
		return pc
	}
	for _, c := range []struct {
		name string
		pc   map[string]any
		want string
	}{
		{"nil", nil, "pca-sdjwt: pcActn must be an object"},
		{"no leaf holder", mod(func(pc map[string]any) { pc["cap_chain"] = []any{map[string]any{"issuer": "iss1"}} }), "pca-sdjwt: cap_chain leaf holder is missing"},
		{"infinite exp", mod(func(pc map[string]any) { pc["exp"] = math.Inf(1) }), "pca-sdjwt: PCActn.exp must be a finite number (epoch ms)"},
		{"nan iat", mod(func(pc map[string]any) { pc["iat"] = math.NaN() }), "pca-sdjwt: PCActn.iat must be a finite number (epoch ms)"},
	} {
		tok, err := IssuePcaSdJwt(c.pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
		if err == nil || tok != "" || err.Error() != c.want {
			t.Errorf("%s: %q %v", c.name, tok, err)
		}
	}
}

func TestP3xSdjwtPresentKeyBindingMembers(t *testing.T) {
	sd, err := IssuePcaSdJwt(l7sdPc(), SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err != nil {
		t.Fatal(err)
	}
	last := func(s string) string { return s[strings.LastIndex(s, "~")+1:] }
	full, err := PresentSdJwt(sd, nil, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed, Audience: l7sdSP("A"), Nonce: l7sdSP("N"), Iat: l7sdFP(1234)})
	if err != nil {
		t.Fatal(err)
	}
	p := p3xJwtPayload(t, last(full))
	if p["iat"] != 1234.0 || p["aud"] != "A" || p["nonce"] != "N" {
		t.Fatalf("key-binding payload %v", p)
	}
	bare, err := PresentSdJwt(sd, nil, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed})
	if err != nil {
		t.Fatal(err)
	}
	p = p3xJwtPayload(t, last(bare))
	if _, has := p["aud"]; has {
		t.Errorf("an aud was written: %v", p)
	}
	if _, has := p["nonce"]; has {
		t.Errorf("a nonce was written: %v", p)
	}
	iat, _ := p["iat"].(float64)
	if math.Abs(iat-float64(time.Now().Unix())) > 5 {
		t.Errorf("default iat %v is not the current time in seconds", p["iat"])
	}
	tok, err := PresentSdJwt(sd, nil, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed, Alg: l7sdSP("ES256")})
	if err == nil || tok != "" {
		t.Errorf("an alg that does not fit the key: %q %v", tok, err)
	}
	tok, err = PresentSdJwt(sd, nil, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed, Iat: l7sdFP(math.NaN())})
	if err == nil || tok != "" {
		t.Errorf("a non-finite iat: %q %v", tok, err)
	}
}

func TestP3xSdjwtPresentNestedErrorsReturnNoToken(t *testing.T) {
	bad := "e30"
	outer := l7sdDisclosure(t, "s1", "claim", map[string]any{"_sd": []any{sdjwtHash(bad)}})
	tok := l7sdSigned(t, `{"_sd":["`+sdjwtHash(outer)+`"],"_sd_alg":"sha-256"}`) + outer + "~" + bad + "~"
	out, err := PresentSdJwt(tok, []string{"claim"}, nil)
	if err == nil || out != "" {
		t.Errorf("a nested bad disclosure under a selected claim: %q %v", out, err)
	}
	tok = l7sdSigned(t, `{"claimx":{"_sd":["`+sdjwtHash(bad)+`"]},"_sd_alg":"sha-256"}`) + bad + "~"
	out, err = PresentSdJwt(tok, []string{"claimx"}, nil)
	if err == nil || out != "" {
		t.Errorf("a bad disclosure under a clear claim: %q %v", out, err)
	}
}

func TestP3xSdjwtPresentKeepsLookingPastANonStringOrAbsentDigest(t *testing.T) {
	outer := l7sdDisclosure(t, "s1", "claim", "v")
	tok := l7sdSigned(t, `{"_sd":[5,"`+sdjwtHash("absent")+`","`+sdjwtHash(outer)+`"],"_sd_alg":"sha-256"}`) + outer + "~"
	out, err := PresentSdJwt(tok, []string{"claim"}, nil)
	if err != nil || !strings.Contains(out, "~"+outer+"~") {
		t.Fatalf("%q %v", out, err)
	}
}

func TestP3xSdjwtProcessRefusesARepeatedDigest(t *testing.T) {
	const want = "a digest appears more than once in the payload"
	_, _, err := sdjwtProcess(map[string]any{"arr": []any{map[string]any{"...": "d1"}, map[string]any{"...": "d1"}}},
		map[string]*sdjwtDisclosure{"d1": {parts: []any{"salt", "v"}}})
	if err == nil || err.Error() != want {
		t.Errorf("array: %v", err)
	}
	_, _, err = sdjwtProcess(map[string]any{"_sd": []any{"d1", "d1"}},
		map[string]*sdjwtDisclosure{"d1": {parts: []any{"salt", "name", "v"}}})
	if err == nil || err.Error() != want {
		t.Errorf("_sd list: %v", err)
	}
}

func TestP3xSdjwtKeyBindingKeyForms(t *testing.T) {
	o := SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ExpectedAudience: []string{"issuer-aud"}, ExpectedKbAudience: []string{"kb-aud"}}
	tok := l7sdPresented(t)
	holder, err := ImportEd25519PublicKey(l7sdPub(l7sdHolderSeed))
	if err != nil {
		t.Fatal(err)
	}
	o.KeyBindingKey = holder
	if r := VerifyPcaSdJwt(tok, o); !r.OK {
		t.Fatalf("the holder key as a JOSE key: %q", r.Reason)
	}
	o.KeyBindingKey = l7sdIssuerKey(t)
	if r := VerifyPcaSdJwt(tok, o); r.OK || r.Reason != "cnf key does not match the expected keyBindingKey" {
		t.Fatalf("another key: %v %q", r.OK, r.Reason)
	}
	o.KeyBindingKey = map[string]any{"x": "AA"}
	if r := VerifyPcaSdJwt(tok, o); r.OK || r.Reason != "key is not a JWK" {
		t.Fatalf("a map that is no JWK: %v %q", r.OK, r.Reason)
	}
}

func TestP3xSdjwtKeyBindingIatEqualToNowIsNotInTheFuture(t *testing.T) {
	pc := l7sdPc()
	pc["iat"] = float64(1000000)
	pc["exp"] = float64(9000000000000)
	sd, err := IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed, KeyBinding: &SdJwtKeyBindingEmbed{HolderPublicKey: l7sdPub(l7sdHolderSeed)}})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := PresentSdJwt(sd, []string{"cap_chain"}, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed, Audience: l7sdSP("kb-aud"), Iat: l7sdFP(1060)})
	if err != nil {
		t.Fatal(err)
	}
	o := SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ExpectedAudience: []string{"issuer-aud"}, ExpectedKbAudience: []string{"kb-aud"}, NowMs: l7sdFP(1060000), KbMaxAgeSec: l7sdFP(60)}
	if r := VerifyPcaSdJwt(tok, o); !r.OK {
		t.Fatalf("an iat equal to now with no tolerance: %q", r.Reason)
	}
}

func TestP3xSdjwtLargestRepresentableNowIsAccepted(t *testing.T) {
	tok := l7sdSigned(t, `{"aud":"x","exp":99999999999999,"iat":1000,"iss":"i","sub":"s"}`)
	r := VerifyPcaSdJwt(tok, SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), NowMs: l7sdFP(8.64e15)})
	if r.Reason == "now is not a representable time" {
		t.Fatal("8.64e15 ms is a valid time")
	}
}

func TestP3xSdjwtThumbXPerKeyKind(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	check := func(name string, k any, want string, wantOk bool) {
		t.Helper()
		got, ok, err := sdjwtThumbX(k)
		if err != nil || ok != wantOk || got != want {
			t.Errorf("%s: %q %t %v, want %q %t", name, got, ok, err, want, wantOk)
		}
	}
	check("nil key", (*JOSEKey)(nil), "", false)
	check("empty key", &JOSEKey{}, "", false)
	check("ed25519", &JOSEKey{Ed25519: make([]byte, 32)}, b64(make([]byte, 32)), true)
	check("ed448", &JOSEKey{Ed448: make([]byte, 57)}, b64(make([]byte, 57)), true)
	check("p256", &JOSEKey{EC: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(5)}}, b64(append(make([]byte, 31), 5)), true)
	check("p521", &JOSEKey{EC: &ecdsa.PublicKey{Curve: elliptic.P521(), X: big.NewInt(5)}}, b64(append(make([]byte, 65), 5)), true)
	check("raw bytes", []byte{1, 2, 3}, b64([]byte{1, 2, 3}), true)
	check("jwk", map[string]any{"kty": "OKP", "x": "abc"}, "abc", true)
	check("jwk without x", map[string]any{"kty": "OKP"}, "", false)
	if _, _, err := sdjwtThumbX(map[string]any{"x": "abc"}); err == nil || err.Error() != "key is not a JWK" {
		t.Errorf("a map without kty: %v", err)
	}
}

func TestP3xSdjwtPublicPartKeepsOnlyTheSymmetricKeyMember(t *testing.T) {
	out := sdjwtPublicPart(map[string]any{"kty": "oct", "k": "abc", "d": "secret", "x": "pub"})
	if _, has := out["d"]; has {
		t.Errorf("a private member survived: %v", out)
	}
	if out["k"] != "abc" || out["x"] != "pub" || out["kty"] != "oct" {
		t.Errorf("public members lost: %v", out)
	}
}
