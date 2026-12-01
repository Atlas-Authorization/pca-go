package pca

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

// ratchetKillReader hands out 64 zero bytes first, then 64 bytes of 7.
type ratchetKillReader struct{ calls int }

func (r *ratchetKillReader) Read(p []byte) (int, error) {
	fill := byte(7)
	if r.calls == 0 {
		fill = 0
	}
	r.calls++
	for i := range p {
		p[i] = fill
	}
	return len(p), nil
}

func TestKillRDecodeRefusesAWrongLength(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		if _, err := rDecode(make([]byte, n)); err == nil || !strings.Contains(err.Error(), "bad length") {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

func TestKillRRandScalarNeverReturnsZero(t *testing.T) {
	saved := rand.Reader
	rd := &ratchetKillReader{}
	rand.Reader = rd
	defer func() { rand.Reader = saved }()
	k := rRandScalar()
	if k.Equal(ed.NewScalar()) == 1 {
		t.Fatal("a zero scalar was returned")
	}
	want, err := ed.NewScalar().SetUniformBytes(bytes.Repeat([]byte{7}, 64))
	if err != nil || k.Equal(want) != 1 || rd.calls != 2 {
		t.Fatalf("the second draw must be used: calls=%d err=%v", rd.calls, err)
	}
}
