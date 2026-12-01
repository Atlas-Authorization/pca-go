package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"strings"
	"testing"
)

func lane8Nest(n int) any {
	var v any = []any{}
	for i := 1; i < n; i++ {
		v = []any{v}
	}
	return v
}

func lane8SaltOf(string) func() string { return func() string { return "salt" } }

func TestLane8Ap2SdDigestUnsupportedAlg(t *testing.T) {
	if got, err := Ap2SdDigest("abc", "md5"); got != "" || err == nil {
		t.Fatalf("%q %v", got, err)
	}
}

func TestLane8Ap2IsB64u43RefusesBadCharacters(t *testing.T) {
	good := strings.Repeat("A", 43)
	if s, ok := ap2IsB64u43(good); !ok || s != good {
		t.Fatal("43 valid characters")
	}
	bad := strings.Repeat("A", 42) + "+"
	if s, ok := ap2IsB64u43(bad); ok || s != "" {
		t.Fatalf("a 43-character string with a non-alphabet character: %q %v", s, ok)
	}
}

func TestLane8Ap2PublicKeyNeedsTwo32ByteCoordinates(t *testing.T) {
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ap2PublicKey(kp.PublicJwk["x"].(string), kp.PublicJwk["y"].(string)); !ok {
		t.Fatal("control")
	}
	xb, _ := Ap2B64uDecode(kp.PublicJwk["x"].(string), "x")
	yb, _ := Ap2B64uDecode(kp.PublicJwk["y"].(string), "y")
	both := append(append([]byte{}, xb...), yb...)
	// the same 64 bytes cut after 31 bytes: still 65 bytes with the prefix, but the coordinates are not 32 bytes each
	if _, ok := ap2PublicKey(ap2B64uEnc(both[:31]), ap2B64uEnc(both[31:])); ok {
		t.Error("coordinates of 31 and 33 bytes are refused")
	}
}

func TestLane8Ap2ParseJwtSegmentsMustBeNonEmpty(t *testing.T) {
	const sdMsg = "SD-JWT: issuer JWT must be header.payload.signature"
	for _, tok := range []string{".b.c~", "a..c~", "a.b.~"} {
		if _, err := Ap2ParseSdJwtHop(tok); err == nil || err.Error() != sdMsg {
			t.Errorf("%s: %v", tok, err)
		}
	}
	if _, err := Ap2ParseSdJwtHop("a.b.c~"); err == nil || err.Error() == sdMsg {
		t.Errorf("one-character segments pass the segment check: %v", err)
	}
	for _, tok := range []string{".b.c", "a..c", "a.b."} {
		if _, err := Ap2ParseJwt(tok, "tok"); err == nil || err.Error() != "tok: must be header.payload.signature" {
			t.Errorf("%s: %v", tok, err)
		}
	}
	if _, err := Ap2ParseJwt("a.b.c", "tok"); err == nil || err.Error() == "tok: must be header.payload.signature" {
		t.Errorf("one-character segments pass the segment check: %v", err)
	}
}

func TestLane8Ap2VerifyHopSignatureNeedsEs256(t *testing.T) {
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Ap2SignSdJwt(map[string]any{"typ": "x"}, map[string]any{"a": "b"}, nil, kp)
	if err != nil {
		t.Fatal(err)
	}
	h, err := Ap2ParseSdJwtHop(tok)
	if err != nil {
		t.Fatal(err)
	}
	h.Header = map[string]any{"alg": "none"}
	// the key is not even read when alg is not ES256: a malformed key is no error then
	if ok, err := Ap2VerifyHopSignature(h, "not a jwk"); ok || err != nil {
		t.Errorf("%v %v", ok, err)
	}
}

func TestLane8Ap2DisclosureArrayShape(t *testing.T) {
	if _, err := ap2DecodeDisclosure(Ap2B64uEncode(`["s"]`)); err == nil || err.Error() != "disclosure: array must have 2 or 3 elements" {
		t.Errorf("one element: %v", err)
	}
	if _, err := ap2DecodeDisclosure(Ap2B64uEncode(`[]`)); err == nil || err.Error() != "disclosure: salt must be a non-empty string" {
		t.Errorf("no element: %v", err)
	}
}

func TestLane8Ap2DisclosureNestingLimits(t *testing.T) {
	process := func(viaElement bool, n int) error {
		b := Ap2NewDisclosureBuilder("", lane8SaltOf(""))
		var payload map[string]any
		if viaElement {
			ph, err := b.Element(lane8Nest(n))
			if err != nil {
				t.Fatal(err)
			}
			payload = map[string]any{"a": []any{ph}}
		} else {
			d, err := b.Property("p", lane8Nest(n))
			if err != nil {
				t.Fatal(err)
			}
			payload = map[string]any{"_sd": []any{d}}
		}
		_, err := Ap2ProcessDisclosures(payload, b.Disclosures, "sha-256")
		return err
	}
	for _, c := range []struct {
		viaElement bool
		n          int
		tooDeep    bool
	}{{true, 31, false}, {true, 32, true}, {false, 32, false}, {false, 33, true}} {
		err := process(c.viaElement, c.n)
		if c.tooDeep && (err == nil || err.Error() != "SD-JWT: nesting too deep") {
			t.Errorf("element=%v n=%d: %v", c.viaElement, c.n, err)
		}
		if !c.tooDeep && err != nil {
			t.Errorf("element=%v n=%d: %v", c.viaElement, c.n, err)
		}
	}
}

func TestLane8Ap2DisclosureBuilderDefaultsAndErrors(t *testing.T) {
	b := Ap2NewDisclosureBuilder("", nil)
	d, err := b.Property("p", "v")
	if err != nil || d == "" || len(b.Disclosures) != 1 {
		t.Fatalf("a nil salt means a random one: %q %v", d, err)
	}
	dec, err := ap2DecodeDisclosure(b.Disclosures[0])
	if err != nil || dec.name != "p" {
		t.Fatalf("%v %v", dec, err)
	}
	if ph, err := b.Element(make(chan int)); err == nil || ph != nil {
		t.Errorf("an element that cannot be serialised: %v %v", ph, err)
	}
	kp, err := GenerateAp2KeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := Ap2SignSdJwt(map[string]any{}, map[string]any{"x": make(chan int)}, nil, kp); err == nil || tok != "" {
		t.Errorf("a payload that cannot be serialised: %q %v", tok, err)
	}
}

func TestLane8Ap2SignWithAnUnusablePrivateKeyFails(t *testing.T) {
	c := elliptic.P256()
	kp := &Ap2KeyPair{priv: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: c, X: c.Params().Gx, Y: c.Params().Gy}, D: new(big.Int).Set(c.Params().N)}}
	// Go's ecdsa may either panic or return an error for an out-of-range scalar; both reject, only a signature is wrong.
	panicked := false
	var tok string
	var err error
	func() {
		defer func() { panicked = recover() != nil }()
		tok, err = Ap2SignJwtEs256(map[string]any{}, map[string]any{"a": "b"}, kp)
	}()
	if !panicked && (err == nil || tok != "") {
		t.Errorf("signing with an out-of-range scalar: %q %v", tok, err)
	}
}
