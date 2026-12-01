package blstkit

import (
	"bytes"
	crand "crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"
)

func bkErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("want error %q, got %v", want, err)
	}
}

func bkKey(t *testing.T, seed byte) (*big.Int, []byte) {
	t.Helper()
	sk, err := BbsKeyGen(bytes.Repeat([]byte{seed}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := BbsSkToPk(sk)
	if err != nil {
		t.Fatal(err)
	}
	return sk, pk
}

func bkMsgs(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte{byte(i), byte(i >> 8), 7}
	}
	return out
}

// bkXMD is expand_message_xmd (RFC 9380 section 5.3.1, SHA-256) restated from the RFC.
func bkXMD(msg []byte, dst string, n int) []byte {
	dp := append([]byte(dst), byte(len(dst)))
	ell := (n + 31) / 32
	h0 := sha256.New()
	h0.Write(make([]byte, 64))
	h0.Write(msg)
	h0.Write([]byte{byte(n >> 8), byte(n), 0})
	h0.Write(dp)
	b0 := h0.Sum(nil)
	h1 := sha256.New()
	h1.Write(b0)
	h1.Write([]byte{1})
	h1.Write(dp)
	prev := h1.Sum(nil)
	out := append([]byte(nil), prev...)
	for i := 2; i <= ell; i++ {
		x := make([]byte, 32)
		for j := range x {
			x[j] = b0[j] ^ prev[j]
		}
		h := sha256.New()
		h.Write(x)
		h.Write([]byte{byte(i)})
		h.Write(dp)
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func TestBbsKillExpandXMD(t *testing.T) {
	for _, n := range []int{1, 31, 32, 33, 48, 64, 65, 96, 100, 255, 300} {
		for _, msg := range [][]byte{nil, []byte("abc")} {
			got := expandXMD(msg, "QUUX-V01-CS02-with-expander-SHA256-128", n)
			if want := bkXMD(msg, "QUUX-V01-CS02-with-expander-SHA256-128", n); !bytes.Equal(got, want) {
				t.Fatalf("n=%d msg=%q: %x != %x", n, msg, got, want)
			}
		}
	}
}

func TestBbsKillScalarHelpers(t *testing.T) {
	for _, z := range []*big.Int{big.NewInt(0), new(big.Int).Set(BbsR), new(big.Int).Mul(BbsR, big.NewInt(3))} {
		_, err := frInv(z)
		bkErr(t, err, "bbs: inverse of zero")
	}
	inv, err := frInv(big.NewInt(3))
	if err != nil || frMul(inv, big.NewInt(3)).Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("inverse of 3: %v %v", inv, err)
	}
	const oor = "bbs: integer out of range for I2OSP"
	_, err = i2osp(big.NewInt(-1), 4)
	bkErr(t, err, oor)
	_, err = i2osp(new(big.Int).Lsh(big.NewInt(1), 32), 4)
	bkErr(t, err, oor)
	b, err := i2osp(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 32), big.NewInt(1)), 4)
	if err != nil || !bytes.Equal(b, []byte{0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("the largest 4-octet integer: %x %v", b, err)
	}
	s := &bbsSer{}
	bkErr(t, s.scalar(new(big.Int).Lsh(big.NewInt(1), 256)), oor)
	if len(s.buf) != 0 {
		t.Fatal("a refused scalar appends nothing")
	}
}

func TestBbsKillStrictPoints(t *testing.T) {
	_, err := strictG1(make([]byte, 47))
	bkErr(t, err, "bbs: not a compressed G1 point")
	_, err = strictG1(make([]byte, 48))
	bkErr(t, err, "bbs: not a compressed G1 point")
	_, err = strictG2(make([]byte, 95))
	bkErr(t, err, "bbs: not a compressed G2 point")
	_, err = strictG2(make([]byte, 96))
	bkErr(t, err, "bbs: not a compressed G2 point")
	_, pk := bkKey(t, 1)
	if _, err := strictG2(pk); err != nil {
		t.Fatal(err)
	}
}

func TestBbsKillKeys(t *testing.T) {
	_, err := BbsKeyGen(make([]byte, 31), nil)
	bkErr(t, err, "bbs: key material must be at least 32 octets")
	ikm := bytes.Repeat([]byte{9}, 32)
	if _, err := BbsKeyGen(ikm, make([]byte, 65535)); err != nil {
		t.Fatalf("key info of 65535 octets is the largest allowed: %v", err)
	}
	_, err = BbsKeyGen(ikm, make([]byte, 65536))
	bkErr(t, err, "bbs: key info must be at most 65535 octets")
	for _, sk := range []*big.Int{nil, big.NewInt(0), new(big.Int).Set(BbsR)} {
		_, err = BbsSkToPk(sk)
		bkErr(t, err, "bbs: secret key is zero")
		_, err = BbsSign(sk, nil, nil, nil)
		bkErr(t, err, "bbs: secret key is zero")
	}
}

func TestBbsKillGenerateKeyPairRefusesZeroEntropy(t *testing.T) {
	sk, pk, err := BbsGenerateKeyPair()
	if err != nil || sk.Sign() == 0 || len(pk) != 96 {
		t.Fatalf("a fresh key pair: %v %v", err, len(pk))
	}
	old := crand.Reader
	crand.Reader = akZeroReader{}
	defer func() { crand.Reader = old }()
	sk, pk, err = BbsGenerateKeyPair()
	if sk != nil || pk != nil {
		t.Fatal("no key comes out of an all-zero draw")
	}
	bkErr(t, err, "bbs: entropy source returned all zeros (RNG failure); refusing to generate a key")
}

type akZeroReader struct{}

func (akZeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestBbsKillGenerators(t *testing.T) {
	_, err := BbsCreateGenerators(-1)
	bkErr(t, err, "bbs: generator count must be a non-negative integer")
	_, err = BbsCreateGenerators(BbsMaxMessages + 2)
	bkErr(t, err, "bbs: at most 1024 messages are supported")
	g, err := BbsCreateGenerators(2)
	if err != nil || len(g) != 2 {
		t.Fatal(err)
	}
}

func TestBbsKillSignatureOctets(t *testing.T) {
	sk, pk := bkKey(t, 1)
	sig, err := BbsSign(sk, pk, []byte("h"), bkMsgs(3))
	if err != nil || len(sig) != 80 {
		t.Fatal(err)
	}
	for _, n := range []int{79, 81} {
		_, _, err = octetsToSignature(make([]byte, n))
		bkErr(t, err, "bbs: signature must be 80 octets")
	}
	with := func(e *big.Int) []byte {
		return append(append([]byte(nil), sig[:48]...), e.FillBytes(make([]byte, 32))...)
	}
	for _, e := range []*big.Int{big.NewInt(0), new(big.Int).Set(BbsR), new(big.Int).Add(BbsR, big.NewInt(1))} {
		_, _, err = octetsToSignature(with(e))
		bkErr(t, err, "bbs: signature scalar e out of range")
	}
	for _, e := range []*big.Int{big.NewInt(1), new(big.Int).Sub(BbsR, big.NewInt(1))} {
		if _, got, err := octetsToSignature(with(e)); err != nil || got.Cmp(e) != 0 {
			t.Fatalf("e=%v: %v", e, err)
		}
	}
}

func TestBbsKillSignErrors(t *testing.T) {
	sk, pk := bkKey(t, 1)
	_, err := BbsSign(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)), pk, nil, bkMsgs(1))
	bkErr(t, err, "bbs: integer out of range for I2OSP")
	_, err = BbsSign(sk, pk, nil, bkMsgs(BbsMaxMessages+1))
	bkErr(t, err, "bbs: at most 1024 messages are supported")
}

func TestBbsKillRandomScalarsAndIndexes(t *testing.T) {
	sk, pk := bkKey(t, 1)
	msgs := bkMsgs(3)
	sig, err := BbsSign(sk, pk, []byte("h"), msgs)
	if err != nil {
		t.Fatal(err)
	}
	scalars := func(n int) []*big.Int {
		out := make([]*big.Int, n)
		for i := range out {
			out[i] = big.NewInt(int64(i + 11))
		}
		return out
	}
	gen := func(rs []*big.Int) ([]byte, error) { return BbsProofGen(pk, sig, []byte("h"), []byte("ph"), msgs, []int{0}, rs) }
	_, err = gen(scalars(6))
	bkErr(t, err, "bbs: expected 7 random scalars, got 6")
	_, err = gen(scalars(8))
	bkErr(t, err, "bbs: expected 7 random scalars, got 8")
	const blind = "bbs: random blinding scalars r1, r2 must be non-zero (RNG failure?)"
	rs := scalars(7)
	rs[0] = big.NewInt(0)
	_, err = gen(rs)
	bkErr(t, err, blind)
	rs = scalars(7)
	rs[1] = big.NewInt(0)
	_, err = gen(rs)
	bkErr(t, err, blind)
	rs = scalars(7)
	rs[2] = big.NewInt(0)
	if _, err = gen(rs); err != nil {
		t.Fatalf("only r1 and r2 must be non-zero: %v", err)
	}
	rs = scalars(7)
	rs[1] = new(big.Int).Set(BbsR) // non-zero as an integer, zero as a scalar
	_, err = gen(rs)
	bkErr(t, err, "bbs: inverse of zero")

	_, err = BbsProofGen(pk, sig[:79], nil, nil, msgs, nil, nil)
	bkErr(t, err, "bbs: signature must be 80 octets")
	_, err = BbsProofGen(pk, sig, nil, nil, msgs, []int{3}, nil)
	bkErr(t, err, "bbs: disclosed index 3 out of range [0, 3)")
	_, err = BbsProofGen(pk, sig, nil, nil, msgs, []int{-1}, nil)
	bkErr(t, err, "bbs: disclosed index -1 out of range [0, 3)")
	_, err = BbsProofGen(pk, sig, nil, nil, msgs, []int{1, 1}, nil)
	bkErr(t, err, "bbs: duplicate disclosed index 1")
	_, err = BbsProofGen(pk, sig, nil, nil, bkMsgs(BbsMaxMessages+1), nil, nil)
	bkErr(t, err, "bbs: at most 1024 messages are supported")
	if err := validateIndexes([]int{2}, 3); err != nil {
		t.Fatal(err)
	}
}

func TestBbsKillProofVerifyPairing(t *testing.T) {
	sk, pk := bkKey(t, 1)
	sk2, pk2 := bkKey(t, 2)
	msgs := bkMsgs(3)
	h, ph := []byte("h"), []byte("ph")
	sig, err := BbsSign(sk, pk, h, msgs)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BbsProofGen(pk, sig, h, ph, msgs, []int{0, 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	disclosed := [][]byte{msgs[0], msgs[2]}
	if r := BbsProofVerifyDetailed(pk, proof, h, ph, disclosed, []int{0, 2}); !r.Ok {
		t.Fatalf("an honest proof: %+v", r)
	}
	// a proof built from a signature of another key keeps a valid challenge but fails the pairing
	foreign, err := BbsSign(sk2, pk2, h, msgs)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := BbsProofGen(pk, foreign, h, ph, msgs, []int{0, 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := BbsProofVerifyDetailed(pk, bad, h, ph, disclosed, []int{0, 2}); r.Ok || r.Reason != "pairing-mismatch" {
		t.Fatalf("a foreign signature: %+v", r)
	}
}

func TestBbsKillProofOctets(t *testing.T) {
	sk, pk := bkKey(t, 1)
	msgs := bkMsgs(3)
	sig, err := BbsSign(sk, pk, nil, msgs)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BbsProofGen(pk, sig, nil, nil, msgs, []int{0}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := octetsToProof(proof); err != nil {
		t.Fatal(err)
	}
	_, err = readScalar(append(make([]byte, 0), BbsR.FillBytes(make([]byte, 32))...), 0)
	bkErr(t, err, "bbs: proof scalar out of range")
	if v, err := readScalar(new(big.Int).Sub(BbsR, big.NewInt(1)).FillBytes(make([]byte, 32)), 0); err != nil || v.Cmp(new(big.Int).Sub(BbsR, big.NewInt(1))) != 0 {
		t.Fatal("r-1 is in range")
	}
	rb := BbsR.FillBytes(make([]byte, 32))
	last := append(append([]byte(nil), proof[:len(proof)-32]...), rb...) // the challenge is out of range
	_, err = octetsToProof(last)
	bkErr(t, err, "bbs: proof scalar out of range")
	mid := append([]byte(nil), proof...)
	copy(mid[len(mid)-64:], rb) // the last undisclosed message scalar is out of range
	_, err = octetsToProof(mid)
	bkErr(t, err, "bbs: proof scalar out of range")
	_, err = octetsToProof(proof[:len(proof)-1])
	bkErr(t, err, "bbs: malformed proof length")
	_, err = octetsToProof(proof[:271])
	bkErr(t, err, "bbs: malformed proof length")
}

// The 1024-message limit is inclusive for both signatures and proofs.
func TestBbsKillMessageLimit(t *testing.T) {
	sk, pk := bkKey(t, 1)
	msgs := bkMsgs(BbsMaxMessages)
	sig, err := BbsSign(sk, pk, nil, msgs)
	if err != nil {
		t.Fatal(err)
	}
	if r := BbsVerifyDetailed(pk, sig, nil, msgs); !r.Ok {
		t.Fatalf("1024 messages verify: %+v", r)
	}
	r := BbsVerifyDetailed(pk, sig, nil, bkMsgs(BbsMaxMessages+1))
	if r.Ok || r.Reason != "disclosed-length-mismatch" {
		t.Fatalf("1025 messages: %+v", r)
	}
	proof, err := BbsProofGen(pk, sig, nil, nil, msgs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := BbsProofVerifyDetailed(pk, proof, nil, nil, nil, nil); !r.Ok {
		t.Fatalf("a proof over 1024 undisclosed messages: %+v", r)
	}
	long := append(append([]byte(nil), proof[:len(proof)-32]...), append(big.NewInt(1).FillBytes(make([]byte, 32)), proof[len(proof)-32:]...)...)
	if r := BbsProofVerifyDetailed(pk, long, nil, nil, nil, nil); r.Ok || r.Reason != "malformed-proof" {
		t.Fatalf("1025 messages in a proof: %+v", r)
	}
}
