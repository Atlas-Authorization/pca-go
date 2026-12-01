package pca

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func vcKillSeed() []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = byte(i + 7)
	}
	return s
}

func vcKillPassport() map[string]any {
	return map[string]any{"id": "p-1", "model_id": "m", "operator": "o", "hardware_rooted": true, "issued_at": float64(1700000000)}
}

func vcKillPayload(t *testing.T, sd string) map[string]any {
	t.Helper()
	jwt := strings.Split(sd, "~")[0]
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(jwt, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestVCKillDidKeyRoundTrip(t *testing.T) {
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(200 + i)
	}
	did, err := DidKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Ed25519FromDidKey(did)
	if err != nil || string(got) != string(pub) {
		t.Fatalf("round trip failed: %v", err)
	}
}

func TestVCKillPassportToVCSeedRefused(t *testing.T) {
	out, err := PassportToVC(vcKillPassport(), PassportToVCArgs{IssuerSeed: make([]byte, 31)})
	if err == nil || err.Error() != "pca-vc: the issuer key must be a 32-byte Ed25519 seed" || out != "" {
		t.Fatalf("got %q %v", out, err)
	}
}

func TestVCKillPassportToVCNoDigests(t *testing.T) {
	now := 1700000000.0
	sd, err := PassportToVC(vcKillPassport(), PassportToVCArgs{IssuerSeed: vcKillSeed(), NowSec: &now})
	if err != nil {
		t.Fatal(err)
	}
	p := vcKillPayload(t, sd)
	if _, has := p["_sd_alg"]; has {
		t.Fatal("_sd_alg present without digests")
	}
	cs := p["vc"].(map[string]any)["credentialSubject"].(map[string]any)
	if _, has := cs["_sd"]; has {
		t.Fatal("_sd present without digests")
	}
}

func TestVCKillPassportToVCOneDigest(t *testing.T) {
	now := 1700000000.0
	pp := vcKillPassport()
	pp["weights_digest"] = "abc"
	sd, err := PassportToVC(pp, PassportToVCArgs{IssuerSeed: vcKillSeed(), NowSec: &now})
	if err != nil {
		t.Fatal(err)
	}
	p := vcKillPayload(t, sd)
	if p["_sd_alg"] != "sha-256" {
		t.Fatalf("_sd_alg = %v", p["_sd_alg"])
	}
	cs := p["vc"].(map[string]any)["credentialSubject"].(map[string]any)
	if l, _ := cs["_sd"].([]any); len(l) != 1 {
		t.Fatalf("_sd = %v", cs["_sd"])
	}
}

func TestVCKillPassportToVCWallClock(t *testing.T) {
	before := time.Now().Unix()
	sd, err := PassportToVC(vcKillPassport(), PassportToVCArgs{IssuerSeed: vcKillSeed()})
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().Unix()
	iat := int64(vcKillPayload(t, sd)["iat"].(float64))
	if iat < before || iat > after {
		t.Fatalf("iat %d outside [%d,%d]", iat, before, after)
	}
}

func TestVCKillDuplicateDisclosure(t *testing.T) {
	now := 1700000000.0
	pp := vcKillPassport()
	pp["weights_digest"] = "abc"
	sd, err := PassportToVC(pp, PassportToVCArgs{IssuerSeed: vcKillSeed(), NowSec: &now})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(sd, "~")
	dup := sd + parts[1] + "~"
	pub := ed25519.NewKeyFromSeed(vcKillSeed()).Public().(ed25519.PublicKey)
	_, err = VerifyPassportVC(dup, pub, VerifyPassportVCOptions{NowSec: &now})
	if err == nil || err.Error() != "pca-vc: duplicate disclosure" {
		t.Fatalf("got %v", err)
	}
}

func TestVCKillNodeBase64Trim(t *testing.T) {
	if got := string(nodeBase64Lenient("QUJDR")); got != "ABC" {
		t.Fatalf("got %q", got)
	}
}

func vcKillSign(base string) string {
	k := ed25519.NewKeyFromSeed(vcKillSeed())
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(k, []byte(base)))
}

func vcKillPub() []byte {
	return ed25519.NewKeyFromSeed(vcKillSeed()).Public().(ed25519.PublicKey)
}

func vcKillSigned(t *testing.T, created *float64) (map[string]any, []HTTPHeader) {
	t.Helper()
	hs := []HTTPHeader{{"Content-Type", "a"}}
	out, err := SignRequestMessage(SignRequestArgs{Method: "GET", URL: "https://example.com/x", Headers: hs, Seed: vcKillSeed(), KeyID: "k", Created: created})
	if err != nil {
		t.Fatal(err)
	}
	return out, hs
}

func TestVCKillSignWallClock(t *testing.T) {
	before := time.Now().Unix()
	out, _ := vcKillSigned(t, nil)
	after := time.Now().Unix()
	m := regexp.MustCompile(`;created=(\d+)`).FindStringSubmatch(out["signatureInput"].(string))
	if m == nil {
		t.Fatal("no created parameter")
	}
	c, _ := strconv.ParseInt(m[1], 10, 64)
	if c < before || c > after {
		t.Fatalf("created %d outside [%d,%d]", c, before, after)
	}
}

func TestVCKillVerifyWallClockAndFormats(t *testing.T) {
	out, hs := vcKillSigned(t, nil)
	max := 60.0
	a := VerifyRequestArgs{Method: "GET", URL: "https://example.com/x", Headers: hs, SignatureInput: out["signatureInput"].(string), Signature: out["signature"].(string), MaxAgeSec: &max}
	if !VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("fresh signature refused under the wall clock")
	}
	// an input that starts with '=' still has a parameter list
	b := a
	b.MaxAgeSec = nil
	b.SignatureInput = "=" + strings.TrimPrefix(a.SignatureInput, "sig1=")
	if !VerifyRequestSignature(b, vcKillPub()) {
		t.Fatal("signature input beginning with '=' refused")
	}
	// a signature value without any '=' is refused
	c := a
	c.MaxAgeSec = nil
	raw := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(a.Signature, "sig1="), ":"), ":")
	sig, _ := base64.StdEncoding.DecodeString(raw)
	c.Signature = ":" + base64.RawStdEncoding.EncodeToString(sig) + ":"
	if VerifyRequestSignature(c, vcKillPub()) {
		t.Fatal("signature without an assignment accepted")
	}
}

func TestVCKillVerifyAbsentHeader(t *testing.T) {
	params := `("@method" "x-missing");created=1;keyid="k";alg="ed25519"`
	a := VerifyRequestArgs{Method: "GET", URL: "https://example.com/", SignatureInput: "sig1=" + params}
	// a signature over the base that an ignored lookup error would build
	a.Signature = "sig1=:" + vcKillSign("\"@method\": GET\n\"x-missing\": \n\"@signature-params\": "+params) + ":"
	if VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("covered header absent yet accepted")
	}
	// a signature over the empty base
	a.Signature = "sig1=:" + vcKillSign("") + ":"
	if VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("empty signature base accepted")
	}
}

func TestVCKillVerifyBadURL(t *testing.T) {
	params := `("@method");created=1;keyid="k";alg="ed25519"`
	a := VerifyRequestArgs{Method: "GET", URL: "not-a-url", SignatureInput: "sig1=" + params}
	a.Signature = "sig1=:" + vcKillSign("\"@method\": GET\n\"@signature-params\": "+params) + ":"
	if VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("unparseable URL without a host header accepted")
	}
}
