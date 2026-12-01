package pca

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDpopKillUUID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		u := dpopUUID()
		if !re.MatchString(u) {
			t.Fatalf("not a v4 uuid: %s", u)
		}
		if seen[u] {
			t.Fatalf("repeated uuid %s", u)
		}
		seen[u] = true
	}
}

func TestDpopKillNonce(t *testing.T) {
	secret := make([]byte, 32)
	iss, err := NewDpopNonceIssuer(secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	at := func(f float64) *float64 { return &f }
	n, err := iss.Issue(at(1_000_000_000))
	if err != nil || len(n) != 32 {
		t.Fatalf("%q %v", n, err)
	}
	if !iss.Check(n, at(1_000_000_000)) || !iss.Check(n, at(1_000_000_300)) || iss.Check(n, at(1_000_000_301)) {
		t.Fatal("ttl boundary")
	}
	if !iss.Check(n, at(1_000_000_000-DpopClockSkewSec)) || iss.Check(n, at(1_000_000_000-DpopClockSkewSec-1)) {
		t.Fatal("skew boundary")
	}
	if iss.Check(n, at(math.Inf(1))) || iss.Check(n, at(math.NaN())) || iss.Check(5.0, at(1)) || iss.Check("short", at(1)) || iss.Check(n+"A", at(1_000_000_000)) {
		t.Fatal("rejections")
	}
	other, _ := NewDpopNonceIssuer(append(make([]byte, 31), 1), nil)
	if other.Check(n, at(1_000_000_000)) {
		t.Fatal("another secret")
	}
	for _, c := range []struct {
		v    float64
		want string
	}{{-1, "nonce timestamp out of range"}, {18446744073709551616.0, "nonce timestamp out of range"},
		{1.5, "cannot be converted to a BigInt"}, {math.Inf(1), "cannot be converted to a BigInt"}} {
		if _, err := iss.Issue(at(c.v)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%v: %v", c.v, err)
		}
	}
	if _, err := iss.Issue(at(0)); err != nil {
		t.Fatalf("zero: %v", err)
	}
	cur, err := iss.Issue(nil)
	if err != nil {
		t.Fatalf("now: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(cur)
	if d := int64(binary.BigEndian.Uint64(raw[:8])) - time.Now().Unix(); d < -3 || d > 3 {
		t.Fatalf("the default time is the wall clock in seconds, off by %d", d)
	}
	if !iss.Check(cur, nil) {
		t.Fatal("a fresh nonce checks against the wall clock")
	}
	if _, err := NewDpopNonceIssuer(make([]byte, 31), nil); err == nil {
		t.Fatal("short secret")
	}
	for _, ttl := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		if _, err := NewDpopNonceIssuer(secret, &ttl); err == nil {
			t.Fatalf("ttl %v", ttl)
		}
	}
}

type dpopKillStore struct {
	mu   sync.Mutex
	seen map[string]float64
	mode string
}

func (s *dpopKillStore) AddIfAbsent(key string, exp, now float64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == "err" {
		return false, errors.New("store down")
	}
	if s.mode == "always" {
		return true, nil
	}
	if s.seen == nil {
		s.seen = map[string]float64{}
	}
	held, has := s.seen[key]
	if has {
		expired := now >= held
		if s.mode == "gt" {
			expired = now > held
		}
		if s.mode == "early" {
			expired = now >= held-5
		}
		if !expired {
			return false, nil
		}
	}
	s.seen[key] = exp
	return true, nil
}

func TestDpopKillConformanceRunner(t *testing.T) {
	run := func(mode string) ([]string, error) {
		return RunDpopReplayStoreConformance(func() DpopReplayStore { return &dpopKillStore{mode: mode} })
	}
	if f, err := run("ok"); err != nil || len(f) != 0 {
		t.Fatalf("a correct store: %v %v", f, err)
	}
	if f, err := run("gt"); err != nil || len(f) != 1 || f[0] != "an expired entry may be added again (nowSec >= expiresAtSec)" {
		t.Fatalf("boundary store: %v %v", f, err)
	}
	if f, err := run("early"); err != nil || len(f) != 1 || f[0] != "still seen one second before expiry" {
		t.Fatalf("early store: %v %v", f, err)
	}
	f, err := run("always")
	if err != nil || len(f) != 3 || f[0] != "second sight of the same key returns false" || f[1] != "still seen one second before expiry" ||
		f[2] != "16 concurrent adds of one key: exactly one wins (got 16)" {
		t.Fatalf("always-true store: %v %v", f, err)
	}
	if f, err := run("err"); err == nil || f != nil || err.Error() != "store down" {
		t.Fatalf("failing store: %v %v", f, err)
	}
	if _, err := RunDpopReplayStoreConformance(func() DpopReplayStore { return &dpopKillStore{mode: "err"} }); err == nil {
		t.Fatal("a store error aborts the run")
	}
}

func TestDpopKillInMemoryStore(t *testing.T) {
	if _, err := NewInMemoryDpopReplayStore(0); err == nil {
		t.Fatal("zero entries")
	}
	s, _ := NewInMemoryDpopReplayStore(1)
	if ok, err := s.AddIfAbsent("a", 200, 100); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.AddIfAbsent("a", 200, 199); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.AddIfAbsent("b", 300, 150); ok || err == nil || err.Error() != "replay store is full" {
		t.Fatalf("full: %v %v", ok, err)
	}
	if ok, err := s.AddIfAbsent("b", 300, 200); !ok || err != nil {
		t.Fatalf("an expired entry frees its slot: %v %v", ok, err)
	}
	if ok, _ := s.AddIfAbsent("a", 400, 200); ok {
		t.Fatal("b holds the only slot")
	}
}
