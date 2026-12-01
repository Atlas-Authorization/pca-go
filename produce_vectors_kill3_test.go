package pca

import (
	"bytes"
	"errors"
	"testing"
)

type p1xFnDsaProbe struct{ keySeed, signSeed []byte }

func p1xFnDsaBackend(t *testing.T, p *p1xFnDsaProbe, keygenErr error) {
	t.Helper()
	fnKillBackend(t, &FalconBackend{
		Verify: func(_, _, _ []byte) (bool, error) { return false, nil },
		KeygenSeeded: func(_ string, seed []byte) ([]byte, []byte, error) {
			p.keySeed = append([]byte(nil), seed...)
			if keygenErr != nil {
				return nil, nil, keygenErr
			}
			return make([]byte, FnDsa512PublicKeyBytes), []byte("sk"), nil
		},
		SignSeeded: func(_, _, seed []byte) ([]byte, error) {
			p.signSeed = append([]byte(nil), seed...)
			return make([]byte, FnDsa512SignatureBytes), nil
		},
	})
}

func p1xSeq(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestP1xProduceVectorFnDsaKeyTakesBothSeedsOfAnyLength(t *testing.T) {
	var p p1xFnDsaProbe
	p1xFnDsaBackend(t, &p, nil)
	v := &vecArgs{pq: map[string]any{"k": map[string]any{"family": "fn-dsa-512", "seed": b64.EncodeToString(p1xSeq(1)), "sign_seed": b64.EncodeToString(p1xSeq(100))}}}
	kp := v.pqKey(map[string]any{"pq": "k"}, "pq")
	if v.err != nil || kp == nil {
		t.Fatalf("a successful key derivation is not a refusal: %v %v", v.err, kp)
	}
	if !bytes.Equal(p.keySeed, p1xSeq(1)) {
		t.Fatalf("keygen seed %x", p.keySeed)
	}
	if _, err := kp.sign([]byte("m")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.signSeed, p1xSeq(100)) {
		t.Fatalf("sign seed %x", p.signSeed)
	}
}

func TestP1xProduceVectorPqKeygenFnDsaFamily(t *testing.T) {
	var p p1xFnDsaProbe
	p1xFnDsaBackend(t, &p, nil)
	out, err := ProduceVector("pq_keygen", map[string]any{"family": "fn-dsa-512", "seed": b64.EncodeToString(p1xSeq(5))}, nil, nil)
	m, _ := out.(map[string]any)
	if err != nil || m == nil || m["public"] != b64.EncodeToString(make([]byte, FnDsa512PublicKeyBytes)) {
		t.Fatalf("got %v %v", out, err)
	}
	if !bytes.Equal(p.keySeed, p1xSeq(5)) {
		t.Fatalf("keygen seed %x", p.keySeed)
	}
	boom := errors.New("keygen boom")
	p1xFnDsaBackend(t, &p, boom)
	out, err = ProduceVector("pq_keygen", map[string]any{"family": "fn-dsa-512", "seed": b64.EncodeToString(p1xSeq(5))}, nil, nil)
	if !errors.Is(err, boom) || out != nil {
		t.Fatalf("a backend failure is returned: %v %v", out, err)
	}
}
