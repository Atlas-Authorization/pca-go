package pca

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

type p8xFailReader struct{}

func (p8xFailReader) Read([]byte) (int, error) { return 0, errors.New("p8x: no entropy") }

func TestP8xAp2SdDigestRefusesNonAscii(t *testing.T) {
	for _, in := range []string{"a\x1f", "\x7f", "é"} {
		got, err := Ap2SdDigest(in, "sha-256")
		if got != "" || err == nil || err.Error() != "digest input must be ASCII" {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if got, err := Ap2SdDigest(" ~", "sha-256"); err != nil || got == "" {
		t.Errorf("the printable ASCII range is accepted: %q %v", got, err)
	}
}

func TestP8xAp2IsB64u43Shapes(t *testing.T) {
	for _, v := range []any{5, nil, "abc", strings.Repeat("A", 44), strings.Repeat("A", 42)} {
		if s, ok := ap2IsB64u43(v); ok || s != "" {
			t.Errorf("%v: %q %v", v, s, ok)
		}
	}
	for _, in := range []string{"+" + strings.Repeat("A", 42), "-" + strings.Repeat("A", 41) + "=", strings.Repeat("A", 42) + "="} {
		if s, ok := ap2IsB64u43(in); ok || s != "" {
			t.Errorf("%q: %q %v", in, s, ok)
		}
	}
	if s, ok := ap2IsB64u43("-" + strings.Repeat("_", 41) + "9"); !ok || s != "-"+strings.Repeat("_", 41)+"9" {
		t.Errorf("the whole alphabet is accepted: %q %v", s, ok)
	}
}

func p8xSeqBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

func TestP8xAp2GenerateKeyPairDrawsAndRetries(t *testing.T) {
	old := ap2RandRead
	defer func() { ap2RandRead = old }()
	calls := 0
	ap2RandRead = func(b []byte) (int, error) {
		calls++
		if len(b) != 32 {
			t.Fatalf("the scalar buffer is %d bytes", len(b))
		}
		if calls > 3 {
			t.Fatal("the generator kept drawing")
		}
		if calls == 1 {
			for i := range b {
				b[i] = 0
			}
			return len(b), nil
		}
		copy(b, p8xSeqBytes(32))
		return len(b), nil
	}
	kp, err := GenerateAp2KeyPair("")
	if err != nil || kp == nil {
		t.Fatalf("got %v %v", kp, err)
	}
	if calls != 2 {
		t.Fatalf("a zero scalar is redrawn exactly once: %d draws", calls)
	}
	want, err := ap2KeyFromScalar(p8xSeqBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	if kp.PublicJwk["x"] != want.PublicJwk["x"] || kp.PublicJwk["y"] != want.PublicJwk["y"] {
		t.Fatalf("the second draw is the key: %v", kp.PublicJwk)
	}
	if _, has := kp.PublicJwk["kid"]; has {
		t.Fatalf("no kid asked, none carried: %v", kp.PublicJwk)
	}
	ap2RandRead = func([]byte) (int, error) { return 0, errors.New("p8x: entropy") }
	if kp, err := GenerateAp2KeyPair(""); kp != nil || err == nil || err.Error() != "p8x: entropy" {
		t.Fatalf("a failed entropy read is an error: %v %v", kp, err)
	}
}

func TestP8xAp2GenerateKeyPairCarriesKid(t *testing.T) {
	kp, err := GenerateAp2KeyPair("k-1")
	if err != nil {
		t.Fatal(err)
	}
	if kp.PublicJwk["kid"] != "k-1" || kp.PublicJwk["kty"] != "EC" || kp.PublicJwk["crv"] != "P-256" {
		t.Fatalf("got %v", kp.PublicJwk)
	}
	if _, has := kp.PublicJwk["d"]; has {
		t.Fatalf("the public JWK never carries d: %v", kp.PublicJwk)
	}
}

func TestP8xAp2Es256VerifyRefusesAnOffCurveKey(t *testing.T) {
	kp, err := ap2KeyFromScalar(p8xSeqBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	yb, err := Ap2B64uDecode(kp.PublicJwk["y"].(string), "y")
	if err != nil {
		t.Fatal(err)
	}
	yb[31] ^= 1
	jwk := map[string]any{"x": kp.PublicJwk["x"], "y": ap2B64uEnc(yb)}
	if _, ok := ap2PublicKey(jwk["x"].(string), jwk["y"].(string)); ok {
		t.Fatal("precondition: the tampered point is off the curve")
	}
	if ap2Es256Verify(jwk, "h.p", make([]byte, 64)) {
		t.Fatal("a key that is not on the curve verified")
	}
}

func TestP8xAp2Es256SignSurfacesAnEntropyFailure(t *testing.T) {
	kp, err := ap2KeyFromScalar(p8xSeqBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	old := rand.Reader
	rand.Reader = p8xFailReader{}
	defer func() { rand.Reader = old }()
	sig, err := ap2Es256Sign(kp.priv, "h.p")
	if err == nil || sig != "" {
		t.Fatalf("got %q %v", sig, err)
	}
}

func TestP8xAp2VerifyJwtEs256ReportsAMalformedKey(t *testing.T) {
	ok, err := Ap2VerifyJwtEs256(&Ap2ParsedJwt{Header: map[string]any{"alg": "ES256"}}, "not a jwk")
	if ok || err == nil {
		t.Fatalf("got %v %v", ok, err)
	}
	h := &Ap2SdJwtHop{Header: map[string]any{"alg": "ES256"}}
	ok, err = Ap2VerifyHopSignature(h, "not a jwk")
	if ok || err == nil {
		t.Fatalf("hop: got %v %v", ok, err)
	}
}

func TestP8xAp2DecodeDisclosureRefusals(t *testing.T) {
	_, want := ap2Utf8Text([]byte{0xff}, "disclosure")
	if want == nil {
		t.Fatal("precondition: 0xff is not UTF-8")
	}
	if d, err := ap2DecodeDisclosure(ap2B64uEnc([]byte{0xff})); d != nil || err == nil || err.Error() != want.Error() {
		t.Fatalf("not UTF-8: %v %v", d, err)
	}
	if d, err := ap2DecodeDisclosure(Ap2B64uEncode(`"x"`)); d != nil || err == nil || err.Error() != "disclosure: must be a JSON array" {
		t.Fatalf("not an array: %v %v", d, err)
	}
}

func TestP8xAp2ProcessDisclosuresRefusesAnUndecodableDisclosure(t *testing.T) {
	out, err := Ap2ProcessDisclosures(map[string]any{"a": "b"}, []string{"!!!"}, "sha-256")
	if out != nil || err == nil {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestP8xAp2NewSaltIs128Bits(t *testing.T) {
	raw, err := Ap2B64uDecode(Ap2NewSalt(), "salt")
	if err != nil || len(raw) != 16 {
		t.Fatalf("%d bytes %v", len(raw), err)
	}
}

func TestP8xAp2SignRefusesAnUnserialisableHeader(t *testing.T) {
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := Ap2SignJwtEs256(map[string]any{"x": make(chan int)}, map[string]any{"a": "b"}, kp); err == nil || tok != "" {
		t.Fatalf("got %q %v", tok, err)
	}
}
