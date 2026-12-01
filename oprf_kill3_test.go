package pca

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

func p8xOprfKey() []byte { return OprfSerializeScalar(big.NewInt(12345)) }

func p8xWantErr(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: expected an error", name)
	}
}

func TestP8xOprfHashToScalarUnknownMode(t *testing.T) {
	if s, err := oprfHashToScalar([]byte("x"), "bogus"); err == nil || s != nil {
		t.Fatalf("got %v %v", s, err)
	}
	if _, err := oprfGenerateProof(ed.NewScalar().Add(ed.NewScalar(), rScalarOfU64(5)), rG, rG, rG, rG, "bogus", nil); err == nil {
		t.Fatal("generateProof must refuse an unknown mode")
	}
}

func TestP8xOprfVerifyProofReturnsFalseWithError(t *testing.T) {
	bad := bytes.Repeat([]byte{0xff}, 64)
	ok, err := oprfVerifyProof(rG, rG, rG, rG, bad, "voprf")
	if ok || err == nil {
		t.Fatalf("non-canonical challenge: %v %v", ok, err)
	}
	half := append(make([]byte, 32), bytes.Repeat([]byte{0xff}, 32)...)
	ok, err = oprfVerifyProof(rG, rG, rG, rG, half, "voprf")
	if ok || err == nil {
		t.Fatalf("non-canonical response: %v %v", ok, err)
	}
}

func TestP8xOprfBlindAndBlindEvaluateErrors(t *testing.T) {
	sk, zero, short := p8xOprfKey(), make([]byte, 32), make([]byte, 31)
	long := make([]byte, oprfMaxFramed+1)
	_, _, err := OprfBlind(long, "oprf", nil)
	p8xWantErr(t, "blind long", err)
	_, _, err = OprfBlind([]byte("in"), "oprf", short)
	p8xWantErr(t, "blind short fixed", err)
	_, _, err = OprfBlind([]byte("in"), "oprf", zero)
	p8xWantErr(t, "blind zero fixed", err)

	_, be, err := OprfBlind([]byte("in"), "oprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = OprfBlindEvaluate(sk, be, "poprf", nil, nil)
	p8xWantErr(t, "evaluate mode", err)
	_, _, err = OprfBlindEvaluate(short, be, "oprf", nil, nil)
	p8xWantErr(t, "evaluate short sk", err)
	_, _, err = OprfBlindEvaluate(zero, be, "oprf", nil, nil)
	p8xWantErr(t, "evaluate zero sk", err)
	_, _, err = OprfBlindEvaluate(sk, short, "oprf", nil, nil)
	p8xWantErr(t, "evaluate short element", err)
	_, _, err = OprfBlindEvaluate(sk, be, "voprf", short, nil)
	p8xWantErr(t, "evaluate short pk", err)
	_, _, err = OprfBlindEvaluate(sk, be, "voprf", nil, short)
	p8xWantErr(t, "evaluate short randomness", err)
	ev, proof, err := OprfBlindEvaluate(sk, be, "voprf", nil, nil)
	if err != nil || len(ev) != 32 || len(proof) != 64 {
		t.Fatalf("voprf with a derived key: %d %d %v", len(ev), len(proof), err)
	}
}

func TestP8xOprfFinalizeErrors(t *testing.T) {
	sk, short := p8xOprfKey(), make([]byte, 31)
	in := []byte("in")
	blind, be, err := OprfBlind(in, "voprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, proof, err := OprfBlindEvaluate(sk, be, "voprf", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := OprfPublicKeyFor(sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OprfFinalize(in, blind, ev, "voprf", proof, pk, be); err != nil {
		t.Fatalf("valid finalize: %v", err)
	}
	_, err = OprfFinalize(make([]byte, oprfMaxFramed+1), blind, ev, "voprf", proof, pk, be)
	p8xWantErr(t, "long input", err)
	_, err = OprfFinalize(in, blind, ev, "poprf", proof, pk, be)
	p8xWantErr(t, "mode", err)
	_, err = OprfFinalize(in, short, ev, "voprf", proof, pk, be)
	p8xWantErr(t, "short blind", err)
	_, err = OprfFinalize(in, make([]byte, 32), ev, "oprf", nil, nil, nil)
	p8xWantErr(t, "zero blind", err)
	_, err = OprfFinalize(in, blind, short, "voprf", proof, pk, be)
	p8xWantErr(t, "short evaluated", err)
	const need = "Finalize(voprf): proof, publicKey and blindedElement are required"
	for name, a := range map[string][3][]byte{"proof": {nil, pk, be}, "pk": {proof, nil, be}, "blinded": {proof, pk, nil}} {
		if _, err := OprfFinalize(in, blind, ev, "voprf", a[0], a[1], a[2]); err == nil || err.Error() != need {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = OprfFinalize(in, blind, ev, "voprf", proof, short, be)
	p8xWantErr(t, "short pk", err)
	_, err = OprfFinalize(in, blind, ev, "voprf", proof, pk, short)
	p8xWantErr(t, "short blinded", err)
	_, err = OprfFinalize(in, blind, ev, "voprf", bytes.Repeat([]byte{0xff}, 64), pk, be)
	if err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Errorf("proof verification error is propagated: %v", err)
	}
}

func TestP8xOprfEvaluateErrors(t *testing.T) {
	sk := p8xOprfKey()
	_, err := OprfEvaluate(sk, make([]byte, oprfMaxFramed+1), "oprf")
	p8xWantErr(t, "long", err)
	_, err = OprfEvaluate(sk, []byte("x"), "poprf")
	p8xWantErr(t, "mode", err)
	_, err = OprfEvaluate(make([]byte, 31), []byte("x"), "oprf")
	p8xWantErr(t, "short sk", err)
	_, err = OprfEvaluate(make([]byte, 32), []byte("x"), "oprf")
	p8xWantErr(t, "zero sk", err)
}

func TestP8xOprfPoprfErrors(t *testing.T) {
	sk, short := p8xOprfKey(), make([]byte, 31)
	info := []byte("info")
	long := make([]byte, oprfMaxFramed+1)
	pk, err := OprfPublicKeyFor(sk)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = OprfBlindPoprf(long, info, pk, nil)
	p8xWantErr(t, "blind long input", err)
	_, _, _, err = OprfBlindPoprf([]byte("in"), long, pk, nil)
	p8xWantErr(t, "blind long info", err)
	_, _, _, err = OprfBlindPoprf([]byte("in"), info, short, nil)
	p8xWantErr(t, "blind short pk", err)
	_, _, _, err = OprfBlindPoprf([]byte("in"), info, pk, short)
	p8xWantErr(t, "blind short fixed blind", err)

	blind, be, tweaked, err := OprfBlindPoprf([]byte("in"), info, pk, nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := oprfInfoScalar(info)
	if err != nil {
		t.Fatal(err)
	}
	negKey := ed.NewScalar().Negate(m).Bytes() // sk + m == 0
	const zeroMsg = "BlindEvaluate(poprf): inverse of zero (bad info/key)"
	if _, _, err := OprfBlindEvaluatePoprf(negKey, be, info, nil); err == nil || err.Error() != zeroMsg {
		t.Errorf("blind evaluate with sk+m == 0: %v", err)
	}
	if _, err := OprfEvaluatePoprf(negKey, []byte("in"), info); err == nil || err.Error() != "Evaluate(poprf): inverse of zero (bad info/key)" {
		t.Errorf("evaluate with sk+m == 0: %v", err)
	}
	_, _, err = OprfBlindEvaluatePoprf(short, be, info, nil)
	p8xWantErr(t, "be short sk", err)
	_, _, err = OprfBlindEvaluatePoprf(sk, be, long, nil)
	p8xWantErr(t, "be long info", err)
	_, _, err = OprfBlindEvaluatePoprf(sk, short, info, nil)
	p8xWantErr(t, "be short element", err)
	_, _, err = OprfBlindEvaluatePoprf(sk, be, info, short)
	p8xWantErr(t, "be short randomness", err)
	ev, proof, err := OprfBlindEvaluatePoprf(sk, be, info, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OprfFinalizePoprf([]byte("in"), blind, ev, info, proof, be, tweaked); err != nil {
		t.Fatalf("valid finalize: %v", err)
	}
	in := []byte("in")
	_, err = OprfFinalizePoprf(long, blind, ev, info, proof, be, tweaked)
	p8xWantErr(t, "fin long input", err)
	_, err = OprfFinalizePoprf(in, blind, ev, long, proof, be, tweaked)
	p8xWantErr(t, "fin long info", err)
	_, err = OprfFinalizePoprf(in, short, ev, info, proof, be, tweaked)
	p8xWantErr(t, "fin short blind", err)
	_, err = OprfFinalizePoprf(in, blind, short, info, proof, be, tweaked)
	p8xWantErr(t, "fin short evaluated", err)
	_, err = OprfFinalizePoprf(in, blind, ev, info, proof, short, tweaked)
	p8xWantErr(t, "fin short blinded", err)
	_, err = OprfFinalizePoprf(in, blind, ev, info, proof, be, short)
	p8xWantErr(t, "fin short tweaked", err)
	_, err = OprfFinalizePoprf(in, blind, ev, info, bytes.Repeat([]byte{0xff}, 64), be, tweaked)
	if err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Errorf("proof verification error is propagated: %v", err)
	}
	_, err = OprfEvaluatePoprf(sk, long, info)
	p8xWantErr(t, "eval long input", err)
	_, err = OprfEvaluatePoprf(short, in, info)
	p8xWantErr(t, "eval short sk", err)
	_, err = OprfEvaluatePoprf(sk, in, long)
	p8xWantErr(t, "eval long info", err)
}

func TestP8xOprfRevocationLayerErrors(t *testing.T) {
	sk, short := p8xOprfKey(), make([]byte, 31)
	if s, err := OprfBuildRevocationSet(sk, []string{"a"}, "poprf"); err == nil || s != nil {
		t.Errorf("build mode: %v %v", s, err)
	}
	if s, err := OprfBuildRevocationSet(short, []string{"a"}, "oprf"); err == nil || s != nil {
		t.Errorf("build short sk: %v %v", s, err)
	}
	if s, err := OprfBuildRevocationSet(sk, []string{"\xff"}, "oprf"); err == nil || s != nil {
		t.Errorf("build ill-formed id: %v %v", s, err)
	}
	if s, err := OprfBuildRevocationSet(short, nil, "voprf"); err == nil || s != nil {
		t.Errorf("build voprf public key: %v %v", s, err)
	}
	if f, err := OprfMakeRevocationEvaluator(sk, "poprf"); err == nil || f != nil {
		t.Errorf("evaluator mode: %v %v", f != nil, err)
	}
	if f, err := OprfMakeRevocationEvaluator(short, "voprf"); err == nil || f != nil {
		t.Errorf("voprf evaluator with a bad key must fail at construction: %v %v", f != nil, err)
	}
	if f, err := OprfMakeRevocationEvaluator(short, "oprf"); err != nil || f == nil {
		t.Errorf("an oprf evaluator derives no public key: %v %v", f != nil, err)
	}

	set, err := OprfBuildRevocationSet(sk, []string{"a"}, "voprf")
	if err != nil {
		t.Fatal(err)
	}
	ev, err := OprfMakeRevocationEvaluator(sk, "voprf")
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := OprfIsRevokedPrivate("a", ev, set); err != nil || !rev {
		t.Fatalf("revoked id: %v %v", rev, err)
	}
	if rev, err := OprfIsRevokedPrivate("\xff", ev, set); err == nil || rev {
		t.Errorf("ill-formed id: %v %v", rev, err)
	}
	if rev, err := OprfIsRevokedPrivate("a", ev, &OprfRevocationSet{Outputs: map[string]bool{}, Mode: "bogus"}); err == nil || rev {
		t.Errorf("unknown mode: %v %v", rev, err)
	}
	boom := errors.New("boom")
	if rev, err := OprfIsRevokedPrivate("a", func([]byte) (OprfEvaluated, error) { return OprfEvaluated{}, boom }, set); err != boom || rev {
		t.Errorf("evaluator error: %v %v", rev, err)
	}
	const missing = "isRevokedPrivate(voprf): missing DLEQ proof or service public key"
	noPK := &OprfRevocationSet{Outputs: set.Outputs, Mode: "voprf"}
	if rev, err := OprfIsRevokedPrivate("a", ev, noPK); err == nil || err.Error() != missing || rev {
		t.Errorf("no public key: %v %v", rev, err)
	}
	noProof := func(b []byte) (OprfEvaluated, error) {
		r, err := ev(b)
		r.Proof = nil
		return r, err
	}
	if rev, err := OprfIsRevokedPrivate("a", noProof, set); err == nil || err.Error() != missing || rev {
		t.Errorf("no proof: %v %v", rev, err)
	}
	garbage := func([]byte) (OprfEvaluated, error) { return OprfEvaluated{EvaluatedElement: make([]byte, 31)}, nil }
	oset, err := OprfBuildRevocationSet(sk, []string{"a"}, "oprf")
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := OprfIsRevokedPrivate("a", garbage, oset); err == nil || rev {
		t.Errorf("garbage element: %v %v", rev, err)
	}
}

func TestP8xOprfRateLayerErrors(t *testing.T) {
	sk, short := p8xOprfKey(), make([]byte, 31)
	if h, err := OprfRateTokenHex(short, "id", "w"); err == nil || h != "" {
		t.Errorf("hex short sk: %q %v", h, err)
	}
	if h, err := OprfRateTokenHex(sk, "id", "w"); err != nil || len(h) != 128 {
		t.Errorf("hex: %q %v", h, err)
	}
	if _, err := OprfRateToken(sk, "\xff", "w"); err == nil {
		t.Error("ill-formed identifier")
	}
	if _, err := OprfRateToken(sk, "id", "\xff"); err == nil {
		t.Error("ill-formed window")
	}
	ev := OprfMakeRateEvaluator(sk)
	if r, err := ev([]byte("x"), "\xff"); err == nil || r.EvaluatedElement != nil || r.Proof != nil {
		t.Errorf("evaluator ill-formed window: %+v %v", r, err)
	}
	pk, err := OprfPublicKeyFor(sk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OprfPrivateRateToken("id", "w", ev, pk)
	want, err2 := OprfRateToken(sk, "id", "w")
	if err != nil || err2 != nil || !bytes.Equal(got, want) {
		t.Fatalf("private token: %v %v", err, err2)
	}
	if _, err := OprfPrivateRateToken("\xff", "w", ev, pk); err == nil {
		t.Error("ill-formed identifier")
	}
	if _, err := OprfPrivateRateToken("id", "\xff", ev, pk); err == nil {
		t.Error("ill-formed window")
	}
	if _, err := OprfPrivateRateToken("id", "w", ev, short); err == nil {
		t.Error("short public key")
	}
	boom := errors.New("boom")
	if tok, err := OprfPrivateRateToken("id", "w", func([]byte, string) (OprfEvaluated, error) { return OprfEvaluated{}, boom }, pk); err != boom || tok != nil {
		t.Errorf("evaluator error: %v %v", tok, err)
	}
	noProof := func(b []byte, w string) (OprfEvaluated, error) {
		r, err := ev(b, w)
		r.Proof = nil
		return r, err
	}
	if tok, err := OprfPrivateRateToken("id", "w", noProof, pk); err == nil || tok != nil {
		t.Errorf("missing proof: %v %v", tok, err)
	}
}

func TestP8xOprfDeserializeScalarLengthMessage(t *testing.T) {
	if _, err := OprfDeserializeScalar(make([]byte, 31)); err == nil || err.Error() != "DeserializeScalar: expected 32 bytes, got 31" {
		t.Fatalf("got %v", err)
	}
	if _, err := OprfDeserializeScalar(bytes.Repeat([]byte{0xff}, 32)); err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Fatalf("got %v", err)
	}
}
