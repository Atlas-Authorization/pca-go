package pca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"strings"
	"testing"
)

func TestWebauthnKillCoseReadArguments(t *testing.T) {
	for _, c := range []struct {
		in   []byte
		want int64
		pos  int
	}{
		{[]byte{0x05}, 5, 1},
		{[]byte{0x18, 0x05}, 5, 2},
		{[]byte{0x19, 0x01, 0x00}, 256, 3},
		{[]byte{0x1a, 0x00, 0x01, 0x00, 0x00}, 65536, 5},
		{[]byte{0x20}, -1, 1},
		{[]byte{0x39, 0x01, 0x00}, -257, 3},
	} {
		v, p, err := coseRead(c.in, 0)
		if err != nil || v != c.want || p != c.pos {
			t.Fatalf("% x: got %v %d %v, want %d %d", c.in, v, p, err, c.want, c.pos)
		}
	}
	b, p, err := coseRead([]byte{0x42, 0xAA, 0xBB}, 0)
	if err != nil || string(b.([]byte)) != "\xAA\xBB" || p != 3 {
		t.Fatalf("byte string: %v %d %v", b, p, err)
	}
}

func TestWebauthnKillCoseReadErrors(t *testing.T) {
	const short = "cose: unexpected end of input"
	for _, c := range []struct {
		in  []byte
		msg string
	}{
		{nil, short},
		{[]byte{0x19, 0x01}, short},
		{[]byte{0xa1}, short},
		{[]byte{0xa1, 0x01}, short},
		{[]byte{0x1b, 0, 0, 0, 0, 0, 0, 0, 1}, "cose: unsupported CBOR argument encoding (8-byte or indefinite length)"},
		{[]byte{0x43, 0x01}, "cose: byte string length out of range"},
		{[]byte{0xa1, 0x41, 0x00, 0x00}, "cose: non-integer map key"},
		{[]byte{0x60}, "cose: unsupported CBOR major type 3"},
	} {
		v, _, err := coseRead(c.in, 0)
		if err == nil || err.Error() != c.msg || v != nil {
			t.Fatalf("% x: got %v %v, want %q", c.in, v, err, c.msg)
		}
	}
}

func TestWebauthnKillCoseKeyRefusals(t *testing.T) {
	x32 := append([]byte{0x58, 0x20}, make([]byte, 32)...)
	ec2NoY := append([]byte{0xa3, 0x01, 0x02, 0x20, 0x01, 0x21}, x32...)
	okpNoX := []byte{0xa2, 0x01, 0x01, 0x20, 0x06}
	for _, c := range []struct {
		in  []byte
		msg string
	}{
		{ec2NoY, "coseKeyToJwk: EC2 key missing an x/y coordinate"},
		{okpNoX, "coseKeyToJwk: OKP key missing its public key"},
		{[]byte{0xa0}, "coseKeyToJwk: unsupported COSE key type (kty=undefined)"},
		{[]byte{0x05}, "coseKeyToJwk: COSE_Key is not a CBOR map"},
	} {
		j, err := CoseKeyToJwk(c.in)
		if err == nil || err.Error() != c.msg || j != nil {
			t.Fatalf("% x: got %v %v, want %q", c.in, j, err, c.msg)
		}
	}
}

func TestWebauthnKillResolveKeyErrorsReturnNoAlg(t *testing.T) {
	for _, pub := range []any{
		[]byte{0x05},
		5,
		map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
		map[string]any{"kty": "OKP", "crv": "X25519", "x": "AAAA"},
		map[string]any{"kty": "EC", "crv": "P-384"},
		map[string]any{"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA"},
		map[string]any{"kty": "RSA"},
	} {
		alg, raw, err := webauthnResolveKey(pub)
		if err == nil || alg != "" || raw != nil {
			t.Fatalf("%v: got %q %v %v", pub, alg, raw, err)
		}
	}
}

func webauthnKillPad32(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }

// A raw 64-byte signature whose first byte happens to be 0x30 is a raw r||s pair, not DER.
func TestWebauthnKillES256RawSignatureStartingWithDerTag(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := wkPub(t, &priv.PublicKey)
	for i := 0; i < 200000; i++ {
		signed := []byte{byte(i), byte(i >> 8), byte(i >> 16)}
		h := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := append(webauthnKillPad32(r), webauthnKillPad32(s)...)
		if sig[0] != 0x30 {
			continue
		}
		if !webauthnES256(sig, signed, raw, false) {
			t.Fatal("a 64-byte raw signature is r||s even when it starts with 0x30")
		}
		return
	}
	t.Fatal("no signature starting with 0x30 found")
}

// The low-S rule admits s = N/2 exactly: a signature with that s is built by choosing the key from a fixed nonce.
func TestWebauthnKillES256LowSBoundary(t *testing.T) {
	curve := elliptic.P256()
	n := curve.Params().N
	signed := []byte("low-s boundary")
	h := sha256.Sum256(signed)
	kb := webauthnKillPad32(big.NewInt(0x1234567))
	kpriv, err := ecdsa.ParseRawPrivateKey(curve, kb)
	if err != nil {
		t.Fatal(err)
	}
	r := new(big.Int).Mod(new(big.Int).SetBytes(wkPub(t, &kpriv.PublicKey)[1:33]), n)
	halfN := new(big.Int).Rsh(n, 1)
	// s = k^-1 (h + r d)  =>  d = (s k - h) r^-1 (mod N)
	d := new(big.Int).Mul(halfN, big.NewInt(0x1234567))
	d.Sub(d, new(big.Int).SetBytes(h[:]))
	d.Mul(d, new(big.Int).ModInverse(r, n))
	d.Mod(d, n)
	priv, err := ecdsa.ParseRawPrivateKey(curve, webauthnKillPad32(d))
	if err != nil {
		t.Fatal(err)
	}
	sig := append(webauthnKillPad32(r), webauthnKillPad32(halfN)...)
	if !ecdsa.Verify(&priv.PublicKey, h[:], r, halfN) {
		t.Fatal("test setup: the constructed signature does not verify")
	}
	raw := wkPub(t, &priv.PublicKey)
	if !webauthnES256(sig, signed, raw, true) {
		t.Fatal("s = N/2 is low-S and is accepted")
	}
	high := append(webauthnKillPad32(r), webauthnKillPad32(new(big.Int).Sub(n, halfN))...)
	if webauthnES256(high, signed, raw, true) {
		t.Fatal("s = N - N/2 is high-S and is refused")
	}
	if !webauthnES256(high, signed, raw, false) {
		t.Fatal("the high-S twin verifies when low-S is not required")
	}
}

// A panic raised while verifying (here by the sign-count regression callback) is reported as a failed result.
func TestWebauthnKillVerifyAssertionNeverPanics(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenge := []byte("0123456789abcdef0123456789abcdef")
	cd := []byte(`{"type":"webauthn.get","challenge":"` + b64.EncodeToString(challenge) + `","origin":"https://rp.example"}`)
	rp := sha256.Sum256([]byte("rp.example"))
	ad := append(append([]byte(nil), rp[:]...), 0x01, 0, 0, 0, 3)
	ch := sha256.Sum256(cd)
	sig := ed25519.Sign(priv, append(append([]byte(nil), ad...), ch[:]...))
	stored := 5.0
	a := Assertion{AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig,
		PublicKey: map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64.EncodeToString(pub)}}
	e := WebAuthnExpectations{ExpectedChallenge: challenge, RPID: "rp.example", Origins: []string{"https://rp.example"}, StoredSignCount: &stored}
	if r := VerifyAssertion(a, e); r.OK || r.Reason != "signCount did not increase (possible cloned authenticator)" {
		t.Fatalf("a sign count that did not increase is refused: %+v", r)
	}
	e.OnSignCountRegression = func(float64, float64) { panic("boom") }
	r := VerifyAssertion(a, e)
	if r.OK || !strings.HasPrefix(r.Reason, "verification error (fail closed): ") || !strings.Contains(r.Reason, "boom") {
		t.Fatalf("got %+v", r)
	}
	stored = 2
	if r := VerifyAssertion(a, e); !r.OK || r.Alg != "EdDSA" || r.SignCount != 3 {
		t.Fatalf("a good assertion verifies: %+v", r)
	}
}

// wkPub is the uncompressed SEC1 encoding of an ECDSA public key.
func wkPub(t *testing.T, k *ecdsa.PublicKey) []byte {
	t.Helper()
	b, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
