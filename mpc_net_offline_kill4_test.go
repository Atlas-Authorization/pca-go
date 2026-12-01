package pca

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// The gadget stream is the 61-bit truncation of SHA-256(seed || counter), skipping values at or above the field prime.
func TestK5xMpcGadgetStreamIsA61BitHashChain(t *testing.T) {
	seed := []byte("k5x-gadget-seed")
	g := &mpcGadgetStream{seed: seed}
	ctr := uint64(0)
	for i := 0; i < 64; i++ {
		var want uint64
		for {
			var c [8]byte
			binary.LittleEndian.PutUint64(c[:], ctr)
			ctr++
			h := sha256.Sum256(append(append([]byte(nil), seed...), c[:]...))
			v := binary.LittleEndian.Uint64(h[:8]) & (uint64(1)<<61 - 1)
			if v < mpcPrimeU64 {
				want = v
				break
			}
		}
		if got := g.Next(); !got.IsUint64() || got.Uint64() != want {
			t.Fatalf("draw %d: got %v want %d", i, got, want)
		}
	}
}

func TestK5xMpcParsePairsRefusesABadPair(t *testing.T) {
	good := MpcB64(bytes.Repeat([]byte{1}, 16))
	for name, el := range map[string]any{"not an array": "x", "one element": []any{good}, "three elements": []any{good, good, good}} {
		if _, err := mpcParsePairs([]any{el}, 1, 16); err == nil || err.Error() != "bad pair" {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestK5xMpcOfflineRefusesAShortBaseOtResponseArray(t *testing.T) {
	_, err := n3wRunOffline(t, n3wReplaceRound("ob-R", []any{}))
	a := mpcmWantAbort(t, err, "malformed", 1)
	if got := a.Error(); !bytes.Contains([]byte(got), []byte("bad R array")) {
		t.Fatalf("detail: %s", got)
	}
}

func TestK5xMpcOfflineRefusesABadCommitmentArray(t *testing.T) {
	tamper := func(rd string, d any) any {
		if rd != "ob-C" {
			return d
		}
		m, ok := d.(map[string]any)
		if !ok {
			t.Errorf("ob-C payload is %T", d)
			return d
		}
		return map[string]any{"ct": m["ct"], "com": []any{}}
	}
	_, err := n3wRunOffline(t, tamper)
	a := mpcmWantAbort(t, err, "malformed", 1)
	if got := a.Error(); !bytes.Contains([]byte(got), []byte("bad pair array")) {
		t.Fatalf("detail: %s", got)
	}
}
