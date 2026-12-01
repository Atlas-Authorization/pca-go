package pca

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
)

func p5Dashed(parts ...string) string { return strings.Join(parts, "-") }

func TestP5xDpopUUIDFormatExact(t *testing.T) {
	seq := make([]byte, 16)
	for i := range seq {
		seq[i] = byte(0x10 + i)
	}
	cases := []struct {
		in   []byte
		want string
	}{
		{seq, p5Dashed("10111213", "1415", "4617", "9819", "1a1b1c1d1e1f")},
		{[]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}, p5Dashed("ffffffff", "ffff", "4fff", "bfff", "ffffffffffff")},
		{make([]byte, 16), p5Dashed("00000000", "0000", "4000", "8000", "000000000000")},
	}
	for _, c := range cases {
		if got := dpopUUIDFormat(append([]byte(nil), c.in...)); got != c.want {
			t.Fatalf("got %s want %s", got, c.want)
		}
	}
	if u := dpopUUID(); len(u) != 36 {
		t.Fatalf("uuid %q", u)
	}
}

type p5DpopScript struct {
	mu      sync.Mutex
	n       int
	errs    map[int]error
	raceErr bool
}

func (s *p5DpopScript) AddIfAbsent(key string, exp, now float64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	if s.raceErr && key == "race" {
		return false, errors.New("raceerr")
	}
	if e, ok := s.errs[s.n]; ok {
		return false, e
	}
	return false, nil
}

func TestP5xDpopConformanceKeepsTheFirstStoreError(t *testing.T) {
	_, err := RunDpopReplayStoreConformance(func() DpopReplayStore {
		return &p5DpopScript{errs: map[int]error{1: errors.New("e1"), 2: errors.New("e2")}}
	})
	if err == nil || err.Error() != "e1" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xDpopConformanceReportsAnErrorFromTheRace(t *testing.T) {
	_, err := RunDpopReplayStoreConformance(func() DpopReplayStore { return &p5DpopScript{raceErr: true} })
	if err == nil || err.Error() != "raceerr" {
		t.Fatalf("got %v", err)
	}
}

type p5DpopRecLog struct {
	mu    sync.Mutex
	calls []string
}

type p5DpopRec struct {
	log *p5DpopRecLog
	in  *InMemoryDpopReplayStore
}

func (s p5DpopRec) AddIfAbsent(key string, exp, now float64) (bool, error) {
	s.log.mu.Lock()
	s.log.calls = append(s.log.calls, fmt.Sprintf("%s/%v/%v", key, exp, now))
	s.log.mu.Unlock()
	return s.in.AddIfAbsent(key, exp, now)
}

func TestP5xDpopConformanceCallSequence(t *testing.T) {
	log := &p5DpopRecLog{}
	f, err := RunDpopReplayStoreConformance(func() DpopReplayStore {
		in, _ := NewInMemoryDpopReplayStore(100)
		return p5DpopRec{log: log, in: in}
	})
	if err != nil || len(f) != 0 {
		t.Fatalf("%v %v", f, err)
	}
	want := []string{"a/200/100", "a/200/101", "b/200/101", "a/200/199", "c/200/100", "c/400/200"}
	for i, w := range want {
		if log.calls[i] != w {
			t.Fatalf("call %d: got %s want %s", i, log.calls[i], w)
		}
	}
}

func TestP5xDpopInMemoryStoreKeepsExpiredEntriesUnderCapacity(t *testing.T) {
	s, _ := NewInMemoryDpopReplayStore(10)
	if ok, err := s.AddIfAbsent("old", 100, 50); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.AddIfAbsent("new", 400, 200); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if len(s.seen) != 2 {
		t.Fatalf("an under-capacity store swept: %d entries", len(s.seen))
	}
}

func TestP5xDpopFullStoreRefusesWithFalse(t *testing.T) {
	s, _ := NewInMemoryDpopReplayStore(1)
	s.AddIfAbsent("a", 200, 100)
	ok, err := s.AddIfAbsent("b", 300, 150)
	if ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
}

func TestP5xDpopAlgForJwkErrorsReturnNoAlg(t *testing.T) {
	for _, jwk := range []map[string]any{{"kty": "OKP", "crv": "X25519"}, {"kty": "EC", "crv": "P-111"}, {"kty": "oct"}} {
		alg, err := DpopAlgForJwk(jwk)
		if alg != "" || n7zCodeOf(err) != "unsupported_key" {
			t.Fatalf("%v: %q %v", jwk, alg, err)
		}
	}
}

func TestP5xDpopPublicJwkOfAnUnserializableMember(t *testing.T) {
	if got := dpopPublicJwk(map[string]any{"kty": "OKP", "x": math.NaN()}); got != "{}" {
		t.Fatalf("got %q", got)
	}
}

func TestP5xDpopCreateProofNamesAMissingCurveUndefined(t *testing.T) {
	priv, _ := n7zEdJwks()
	_, err := CreateDpopProof(CreateDpopProofInput{Method: "GET", URL: "https://rs.example/r", PrivateKey: priv, PublicJwk: map[string]any{"kty": "EC"}})
	if err == nil || !strings.Contains(err.Error(), "unsupported EC curve 'undefined' for DPoP") {
		t.Fatalf("got %v", err)
	}
}

func TestP5xDpopIssueRefusesOutOfRangeTimestamps(t *testing.T) {
	iss, _ := NewDpopNonceIssuer(make([]byte, 32), nil)
	for _, v := range []float64{-1, 18446744073709551616.0} {
		n, err := iss.Issue(&v)
		if n != "" || err == nil || err.Error() != "nonce timestamp out of range" {
			t.Fatalf("%v: %q %v", v, n, err)
		}
	}
}

func TestP5xDpopVerifyUnparsableUrlIsNotAnHtuMismatch(t *testing.T) {
	proof := n7zGoodProof(t, 1800000000)
	now := 1800000001.0
	no := false
	_, err := VerifyDpopProof(proof, VerifyDpopProofOptions{Method: "GET", URL: "not a url", NowSec: &now, RequireReplayStore: &no})
	if err == nil || n7zCodeOf(err) == "htu" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xDpopLeafHolderOfAnEmptyStringChain(t *testing.T) {
	_, err := LeafHolderJwk(map[string]any{"cap_chain": ""})
	if n7zCodeOf(err) != "no_leaf" {
		t.Fatalf("got %v", err)
	}
}
