package pca

import (
	"bytes"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

func TestK12xOprfInvertRefusesZero(t *testing.T) {
	if s, err := oprfInvert(ed.NewScalar()); err == nil || s != nil || !strings.Contains(err.Error(), "inverse of zero") {
		t.Fatalf("got %v %v", s, err)
	}
}

func TestK12xOprfHashToGroupFramesInput(t *testing.T) {
	p, err := OprfHashToGroup(make([]byte, oprfMaxFramed+1), "oprf")
	if err == nil || p != nil || !strings.HasPrefix(err.Error(), "HashToGroup: 65536 bytes exceeds") {
		t.Fatalf("got %v %v", p, err)
	}
}

func TestK12xOprfVerifyProofErrors(t *testing.T) {
	// a canonical challenge with a non-canonical response
	proof := append(make([]byte, 32), bytes.Repeat([]byte{0xff}, 32)...)
	ok, err := oprfVerifyProof(rG, rG, rG, rG, proof, "voprf")
	if ok || err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Fatalf("non-canonical response: %v %v", ok, err)
	}
	// an unknown mode is refused
	ok, err = oprfVerifyProof(rG, rG, rG, rG, make([]byte, 64), "bogus")
	if ok || err == nil || !strings.Contains(err.Error(), "unknown OPRF mode") {
		t.Fatalf("unknown mode: %v %v", ok, err)
	}
}

func TestK12xOprfBlindEvaluateRefusesPoprfMode(t *testing.T) {
	sk, _ := oprfKillKey(t, "oprf")
	_, blinded, err := OprfBlind([]byte("x"), "oprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, proof, err := OprfBlindEvaluate(sk, blinded, "poprf", nil, nil)
	if err == nil || ev != nil || proof != nil || !strings.Contains(err.Error(), "mode must be 'oprf' or 'voprf'") {
		t.Fatalf("got %v %v %v", ev, proof, err)
	}
}

func TestK12xOprfVoprfDerivedPublicKeyProofVerifies(t *testing.T) {
	sk, pk := oprfKillKey(t, "voprf")
	in := []byte("x")
	blind, blinded, err := OprfBlind(in, "voprf", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, proof, err := OprfBlindEvaluate(sk, blinded, "voprf", nil, nil)
	if err != nil || len(proof) != 64 {
		t.Fatalf("got %v %d", err, len(proof))
	}
	out, err := OprfFinalize(in, blind, ev, "voprf", proof, pk, blinded)
	if err != nil {
		t.Fatalf("a proof made with the derived public key must verify: %v", err)
	}
	want, err := OprfEvaluate(sk, in, "voprf")
	if err != nil || !bytes.Equal(out, want) {
		t.Fatalf("got %x want %x %v", out, want, err)
	}
	// a bad blinded element for the proof check is refused
	if out, err := OprfFinalize(in, blind, ev, "voprf", proof, pk, []byte("short")); err == nil || out != nil || !strings.Contains(err.Error(), "DeserializeElement") {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestK12xOprfFinalizeFramesInput(t *testing.T) {
	out, err := OprfFinalize(make([]byte, oprfMaxFramed+1), nil, nil, "oprf", nil, nil, nil)
	if err == nil || out != nil || !strings.HasPrefix(err.Error(), "Finalize(input): 65536 bytes exceeds") {
		t.Fatalf("got %v %v", out, err)
	}
	out, err = OprfFinalizePoprf(make([]byte, oprfMaxFramed+1), nil, nil, nil, nil, nil, nil)
	if err == nil || out != nil || !strings.HasPrefix(err.Error(), "Finalize(input): 65536 bytes exceeds") {
		t.Fatalf("poprf: got %v %v", out, err)
	}
}
