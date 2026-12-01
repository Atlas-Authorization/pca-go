package pca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"testing"
)

func TestP2xScittEncodeRefusesOutOfRangeIntKey(t *testing.T) {
	_, err := ScittCborEncode(ScittCborMap{{Key: int64(maxSafeInt) + 1, Value: int64(0)}})
	if err == nil || err.Error() != "cbor: bad integer map key" {
		t.Fatalf("%v", err)
	}
}

func p2xTagChain(n int) any {
	var v any = int64(0)
	for i := 0; i < n; i++ {
		v = ScittCborTag{Tag: 1, Value: v}
	}
	return v
}

func TestP2xScittEncodeTagNestingBoundary(t *testing.T) {
	if _, err := ScittCborEncode(p2xTagChain(512)); err != nil {
		t.Errorf("512 tags: %v", err)
	}
	if _, err := ScittCborEncode(p2xTagChain(513)); err == nil || err.Error() != "cbor: nesting too deep" {
		t.Errorf("513 tags: %v", err)
	}
}

func TestP2xScittDecodeNestingBoundary(t *testing.T) {
	for name, unit := range map[string][]byte{"map value": {0xa1, 0x01}, "tag": {0xc1}} {
		build := func(n int) []byte {
			return append(bytes.Repeat(unit, n), 0x00)
		}
		if _, err := ScittCborDecode(build(512)); err != nil {
			t.Errorf("%s 512: %v", name, err)
		}
		if _, err := ScittCborDecode(build(513)); err == nil || err.Error() != "cbor: nesting too deep" {
			t.Errorf("%s 513: %v", name, err)
		}
	}
}

func TestP2xScittReadHeadReservedAdditionalInfo(t *testing.T) {
	for _, b := range []byte{0x1c, 0x3d, 0x1f} {
		major, arg, err := (&scReader{buf: []byte{b}}).readHead()
		if err == nil || err.Error() != "cbor: unsupported additional information (indefinite/reserved)" || major != 0 || arg != 0 {
			t.Errorf("%#x: %d %d %v", b, major, arg, err)
		}
	}
}

// A path longer than the tree needs is invalid.
func TestP2xScittRootFromInclusionPathRefusesExtraSteps(t *testing.T) {
	leaf := make([]byte, 32)
	if r := ScittRootFromInclusionPath(leaf, 0, 1, [][]byte{make([]byte, 32)}); r != nil {
		t.Fatalf("a one-leaf tree took a path step: %x", r)
	}
}

func p2xEs256Sig(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func TestP2xScittCanonicalEs256Bounds(t *testing.T) {
	one := big.NewInt(1)
	n := scP256N
	half := scP256Half
	cases := []struct {
		name string
		r, s *big.Int
		want bool
	}{
		{"1,1", one, one, true},
		{"r zero", big.NewInt(0), one, false},
		{"s zero", one, big.NewInt(0), false},
		{"r = n-1", new(big.Int).Sub(n, one), one, true},
		{"r = n", n, one, false},
		{"s = half", one, half, true},
		{"s = half+1", one, new(big.Int).Add(half, one), false},
	}
	for _, c := range cases {
		if got := scIsCanonicalEs256(p2xEs256Sig(c.r, c.s)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	for _, l := range []int{0, 10, 63, 65} {
		if scIsCanonicalEs256(make([]byte, l)) {
			t.Errorf("len %d accepted", l)
		}
	}
	if scIsCanonicalEs256(append(p2xEs256Sig(one, one), 0)) {
		t.Error("65 bytes accepted")
	}
}

func TestP2xScittAlgOf(t *testing.T) {
	mk := func(v any) ScittCborMap { return ScittCborMap{{Key: int64(ScittHdrAlg), Value: v}} }
	for name, v := range map[string]any{"unknown int": int64(-9), "text": "EdDSA"} {
		if a, err := scAlgOf(mk(v)); err == nil || err.Error() != "cose: unsupported alg" || a != "" {
			t.Errorf("%s: %q %v", name, a, err)
		}
	}
	if a, err := scAlgOf(mk(int64(-8))); err != nil || a != ScittAlgEdDSA {
		t.Errorf("-8: %q %v", a, err)
	}
	if a, err := scAlgOf(mk(int64(-7))); err != nil || a != ScittAlgES256 {
		t.Errorf("-7: %q %v", a, err)
	}
}

func TestP2xScittSignStatementReportsSignerFailure(t *testing.T) {
	b, err := ScittSignStatement(map[string]any{"a": "b"}, ScittSignStatementOpts{Alg: ScittAlgEdDSA, Key: []byte("short"), Issuer: "iss"})
	if err == nil || b != nil {
		t.Fatalf("%x %v", b, err)
	}
}

func TestP2xScittVerifyReceiptRefusesUndecodableReceipt(t *testing.T) {
	root := "AAAA"
	if ScittVerifyReceipt([]byte{0x1c}, []byte("stmt"), ScittVerifyReceiptOpts{TreeRoot: &root}) {
		t.Fatal("garbage receipt verified")
	}
}

// Each member of a consistency proof must have its type: the path list included.
func TestP2xScittConsistencyProofPathMustBeAList(t *testing.T) {
	root := b64.EncodeToString(make([]byte, 32))
	proof, err := ScittCborEncode([]any{int64(1), int64(1), "x"})
	if err != nil {
		t.Fatal(err)
	}
	if ScittVerifyConsistencyProof(proof, root, root) {
		t.Error("a non-list path verified")
	}
	good, err := ScittCborEncode([]any{int64(1), int64(1), []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if !ScittVerifyConsistencyProof(good, root, root) {
		t.Error("an empty path between equal roots must verify")
	}
}

// p2xP384Forgery builds a P-384 public key and a 64-byte (r, s) pair that verifies against sha256(msg) under that key, so only the
// curve pin can refuse it.
func p2xP384Forgery(t *testing.T, msg []byte) (*ecdsa.PublicKey, []byte) {
	t.Helper()
	c := elliptic.P384()
	prm := c.Params()
	h := sha256.Sum256(msg)
	e := new(big.Int).SetBytes(h[:])
	three := big.NewInt(3)
	var rx, ry *big.Int
	for r := int64(1); r < 1000; r++ {
		x := big.NewInt(r)
		rhs := new(big.Int).Exp(x, three, prm.P)
		rhs.Sub(rhs, new(big.Int).Mul(three, x))
		rhs.Add(rhs, prm.B)
		rhs.Mod(rhs, prm.P)
		if y := new(big.Int).ModSqrt(rhs, prm.P); y != nil {
			rx, ry = x, y
			break
		}
	}
	if rx == nil {
		t.Fatal("no small r found")
	}
	gx, gy := c.ScalarBaseMult(e.Bytes())
	gy.Sub(prm.P, gy)
	dx, dy := c.Add(rx, ry, gx, gy)
	rinv := new(big.Int).ModInverse(rx, prm.N)
	qx, qy := c.ScalarMult(dx, dy, rinv.Bytes())
	pub := &ecdsa.PublicKey{Curve: c, X: qx, Y: qy}
	one := big.NewInt(1)
	if !ecdsa.Verify(pub, h[:], rx, one) {
		t.Fatal("fixture: the forged P-384 signature does not verify")
	}
	return pub, p2xEs256Sig(rx, one)
}

func TestP2xScittVerifyBytesEs256KeyGuards(t *testing.T) {
	msg := []byte("m")
	sig := p2xEs256Sig(big.NewInt(1), big.NewInt(1))
	edPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p384, p384sig := p2xP384Forgery(t, msg)
	cases := map[string]struct {
		pub crypto.PublicKey
		sig []byte
	}{
		"wrong key type": {edPub, sig},
		"typed nil":      {(*ecdsa.PublicKey)(nil), sig},
		"nil X":          {&ecdsa.PublicKey{Curve: elliptic.P256(), Y: big.NewInt(1)}, sig},
		"nil Y":          {&ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1)}, sig},
		"P-384 key":      {p384, p384sig},
	}
	for name, c := range cases {
		if scVerifyBytes(ScittAlgES256, c.pub, msg, c.sig, false) {
			t.Errorf("%s verified", name)
		}
	}
}
