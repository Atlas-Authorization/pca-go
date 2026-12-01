package pca

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"testing"
	"time"
)

func l2cEntropySource(t *testing.T, format string, tr QrngTransport) *HttpQrngSource {
	t.Helper()
	s, err := NewHttpQrngSource(HttpQrngConfig{URL: "https://q.example/api", Format: format, Transport: tr, TimeoutMs: 2000})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestL2cEntropyTransportPanicBecomesError(t *testing.T) {
	s := l2cEntropySource(t, "hex", func(context.Context, string, map[string]string, string) (*QrngResponse, error) { panic("boom") })
	if _, err := s.Fetch(2); err == nil || err.Error() != "QRNG: fetch failed (boom)" {
		t.Fatalf("got %v", err)
	}
}

func TestL2cEntropyTimeoutDoesNotLeakTheTransportGoroutine(t *testing.T) {
	s, err := NewHttpQrngSource(HttpQrngConfig{URL: "https://q.example/api", TimeoutMs: 30, Transport: func(ctx context.Context, _ string, _ map[string]string, _ string) (*QrngResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	base := runtime.NumGoroutine()
	if _, err := s.Fetch(2); err == nil || err.Error() != "QRNG: fetch failed (timeout)" {
		t.Fatalf("got %v", err)
	}
	end := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base {
		t.Fatalf("goroutines %d > baseline %d: the transport goroutine is stuck after the timeout", n, base)
	}
}

func TestL2cEntropyTextBody(t *testing.T) {
	s := l2cEntropySource(t, "hex", func(context.Context, string, map[string]string, string) (*QrngResponse, error) {
		return &QrngResponse{OK: true, Text: func() (string, error) { return "", errors.New("boom text") }}, nil
	})
	if _, err := s.Fetch(2); err == nil || err.Error() != "boom text" {
		t.Fatalf("a body read error was not returned: %v", err)
	}
	s = l2cEntropySource(t, "hex", func(context.Context, string, map[string]string, string) (*QrngResponse, error) {
		return &QrngResponse{OK: true, Text: func() (string, error) { return " abcd ", nil }}, nil
	})
	got, err := s.Fetch(2)
	if err != nil || !bytes.Equal(got, []byte{0xab, 0xcd}) {
		t.Fatalf("U+2000 was not trimmed: %x %v", got, err)
	}
}

func TestL2cEntropyBuildURL(t *testing.T) {
	cases := []struct {
		base  string
		extra []QrngParam
		want  string
	}{
		{"https://h.example/p#f!", nil, "https://h.example/p?length=4#f!"},
		{"https://host/pa@th", nil, "https://host/pa@th?length=4"},
		{"https://user@h.example/p", nil, "https://user@h.example/p?length=4"},
		{"https://h.example/p#a b<é", nil, "https://h.example/p?length=4#a%20b%3C%C3%A9"},
		{"https://h.example/p?length=1&x=%41&length=2&x=%42", []QrngParam{{"k", "azAZ09*-._ ~!"}}, "https://h.example/p?length=4&x=A&x=B&k=azAZ09*-._+%7E%21"},
	}
	for _, c := range cases {
		got, err := entropyBuildURL(c.base, "length", 4, c.extra)
		if err != nil || got != c.want {
			t.Errorf("%q: got %q, %v; want %q", c.base, got, err, c.want)
		}
	}
}

func TestL2cEntropyFormDecode(t *testing.T) {
	for in, want := range map[string]string{
		"a%41":     "aA",
		"%zz":      "%zz",
		"%4":       "%4",
		"%4z":      "%4z",
		"%z4":      "%z4",
		"%0A%10":   "\n\x10",
		"%00":      "\x00",
		"a+b":      "a b",
		"%":        "%",
		"x%41":     "xA",
		"%41%41":   "AA",
		"%e2%82%ac": "€",
	} {
		if got := entropyFormDecode(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestL2cEntropyAssertSecureInvalidURL(t *testing.T) {
	err := entropyAssertSecure("not a url", false)
	var ee *EntropyError
	if !errors.As(err, &ee) || ee.Code != "insecure_transport" || ee.Msg != "QRNG: endpoint URL is not a valid URL" {
		t.Fatalf("got %v", err)
	}
}

func TestL2cEntropyParseBase64FirstCharacter(t *testing.T) {
	if _, err := ParseBase64("!AAA"); err == nil {
		t.Fatal("an invalid first character was accepted")
	}
}

func TestL2cEntropyProportionP(t *testing.T) {
	for k := 1; k <= 24; k++ {
		h := float64(k) / 8
		p, err := entProportionP(h)
		if err != nil {
			t.Fatalf("h=%v: %v", h, err)
		}
		if want := math.Pow(2, -h); math.Abs(p-want) > 1e-12*want {
			t.Errorf("h=%v: p=%v want %v", h, p, want)
		}
	}
	for _, h := range []float64{0.3, 0, 64.125} {
		p, err := entProportionP(h)
		if err == nil || p != 0 {
			t.Errorf("h=%v: got %v, %v", h, p, err)
		}
		c, err := ProportionCutoff(h, 10)
		if err == nil || c != 0 {
			t.Errorf("cutoff h=%v: got %v, %v", h, c, err)
		}
	}
	if p, err := entProportionP(64); err != nil || p != math.Pow(2, -64) {
		t.Errorf("h=64: %v %v", p, err)
	}
}

func TestL2cEntropyHealthTestRejectsLowH(t *testing.T) {
	b := make([]byte, 64)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	h := 0.5
	if v := HealthTestBytes(b, HealthTestOptions{H: &h}); v.OK {
		t.Fatal("h below 1 was accepted")
	}
	if v := HealthTestBytes(b, HealthTestOptions{}); !v.OK {
		t.Fatalf("a varied buffer failed: %+v", v)
	}
}

func l2cMixExpect(t *testing.T, local, quantum []byte, length int) []byte {
	t.Helper()
	ikm := make([]byte, 8)
	binary.BigEndian.PutUint32(ikm, uint32(len(local)))
	binary.BigEndian.PutUint32(ikm[4:], uint32(len(quantum)))
	ikm = append(append(ikm, local...), quantum...)
	info := make([]byte, 4)
	binary.BigEndian.PutUint32(info, uint32(length))
	out, err := hkdf.Key(sha256.New, ikm, []byte("atlas-pca/entropy/salt/v1"), "atlas-pca/entropy/mix/v1"+string(info), length)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestL2cEntropyMixLengthPrefixesAreFullWidth(t *testing.T) {
	mk := func(n int, v byte) []byte { return bytes.Repeat([]byte{v}, n) }
	for _, c := range []struct{ local, quantum []byte }{
		{mk(1<<16, 1), mk(16, 2)},
		{mk(16, 1), mk(1<<15, 2)},
		{mk(16, 1), mk(1<<24, 2)},
	} {
		got, err := MixEntropy(c.local, c.quantum, MixOptions{Length: 32})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, l2cMixExpect(t, c.local, c.quantum, 32)) {
			t.Fatalf("mix of %d local and %d quantum bytes differs from the specified construction", len(c.local), len(c.quantum))
		}
	}
}

type l2cPanicSource struct{}

func (l2cPanicSource) Name() string                { return "panics" }
func (l2cPanicSource) Fetch(int) ([]byte, error) { panic("source blew up") }

func TestL2cEntropySourcePanicFallsBackToLocal(t *testing.T) {
	var seen error
	r, err := SecureSeed(SecureSeedOptions{Source: l2cPanicSource{}, OnQrngError: func(e error) { seen = e }})
	if err != nil || r.UsedQuantum || len(r.Seed) != 32 || r.QuantumByteCount != 0 {
		t.Fatalf("got %+v %v", r, err)
	}
	if seen == nil || seen.Error() != "source blew up" {
		t.Fatalf("observer saw %v", seen)
	}
}
