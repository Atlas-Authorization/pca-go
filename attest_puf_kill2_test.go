package pca

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
)

func TestKill2FuzzyReproduceRejectsMalformedParams(t *testing.T) {
	salt := b64.EncodeToString(make([]byte, 32))
	for name, h := range map[string]FuzzyExtractorHelper{
		"rep zero":       {Sketch: "", Salt: salt, Rep: 0, MessageBits: 4, N: 0},
		"rep negative":   {Sketch: "AA", Salt: salt, Rep: -1, MessageBits: -4, N: 4},
		"rep even":       {Sketch: "AA", Salt: salt, Rep: 2, MessageBits: 4, N: 8},
		"no message":     {Sketch: "", Salt: salt, Rep: 3, MessageBits: 0, N: 0},
		"negative width": {Sketch: "", Salt: salt, Rep: 3, MessageBits: -1, N: -3},
	} {
		key, err := FuzzyReproduce(make([]byte, max(h.N, 0)), h)
		if err == nil || key != nil || err.Error() != "fuzzyReproduce: malformed helper params" {
			t.Errorf("%s: %v %v", name, key, err)
		}
	}
}

// pufStream makes exactly the requested bits, one SHA-256 block per 256 bits, whatever the length.
func TestKill2PufStreamLengths(t *testing.T) {
	prefix := []byte("prefix")
	for _, nbits := range []int{1, 8, 255, 256, 257, 512, 513} {
		var stream []byte
		for blk := 0; blk < (nbits+255)/256; blk++ {
			var ctr [4]byte
			binary.BigEndian.PutUint32(ctr[:], uint32(blk))
			h := sha256.Sum256(append(append([]byte{}, prefix...), ctr[:]...))
			stream = append(stream, h[:]...)
		}
		got := pufStream(prefix, nbits)
		if len(got) != nbits {
			t.Fatalf("%d bits: got %d", nbits, len(got))
		}
		for i := range got {
			if want := (stream[i>>3] >> (i & 7)) & 1; got[i] != want {
				t.Fatalf("%d bits: bit %d is %d, want %d", nbits, i, got[i], want)
			}
		}
	}
}

func TestKill2EnrollPufDefaultsToSystemRandomness(t *testing.T) {
	p := NewSimulatedPuf("dev-k2", fill(16, 7), 160, nil)
	o := EnrollPufOptions{FuzzyExtractorParams: FuzzyExtractorParams{Rep: 5, MessageBits: 32}, Alg: "ed25519"}
	a, err := EnrollPuf(p, []byte("challenge"), o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := EnrollPuf(p, []byte("challenge"), o)
	if err != nil {
		t.Fatal(err)
	}
	if a.Helper.Salt == b.Helper.Salt || a.Helper.Salt == "" {
		t.Fatal("each enrollment draws its own salt")
	}
}

func TestKill2AttestRefusesAnUnnormalizableStatement(t *testing.T) {
	p := NewSimulatedPuf("dev-k2", fill(16, 7), 160, nil)
	enr, err := EnrollPuf(p, []byte("challenge"), EnrollPufOptions{FuzzyExtractorParams: FuzzyExtractorParams{Rep: 5, MessageBits: 32}, Alg: "ed25519"})
	if err != nil {
		t.Fatal(err)
	}
	att, err := CreatePufAttestor(p, *enr)
	if err != nil {
		t.Fatal(err)
	}
	st, err := att.Attest(PufClaims{Measurement: "\xed\xa0\x80", HolderPub: "h", GrantRef: "g", Nonce: "n", Epoch: 1})
	if err == nil || st != nil || !strings.Contains(err.Error(), "lone surrogate") {
		t.Fatalf("%v %v", st, err)
	}
}
