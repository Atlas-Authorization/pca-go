package pca

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

// Zero for the first eight reads, then an error: a loop that counted the wrong way would reach the error instead of giving up.
type m1xZeroThenFailReader struct{ reads int }

func (r *m1xZeroThenFailReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads > 8 {
		return 0, errors.New("m1x ninth read")
	}
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestM1xOprfRandomScalarStopsAtEightDraws(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	z := &m1xZeroThenFailReader{}
	rand.Reader = z
	s, err := OprfRandomScalar()
	if s != nil || err == nil || !strings.Contains(err.Error(), "entropy source returned zero repeatedly") {
		t.Fatalf("got %v %v", s, err)
	}
	if z.reads != 8 {
		t.Fatalf("drew %d times, want 8", z.reads)
	}
}
