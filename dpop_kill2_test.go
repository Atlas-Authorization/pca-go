package pca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func n7zB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func n7zCodeOf(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestN7zDpopNowSecIsTheWallClockInSeconds(t *testing.T) {
	if d := dpopNowSec() - float64(time.Now().Unix()); d < -3 || d > 3 {
		t.Fatalf("off by %v s", d)
	}
}

// n7zQuirkStore is an in-memory replay store with a hook that can misbehave for one call, and an optional expiry rule.
type n7zQuirkStore struct {
	mu        sync.Mutex
	m         map[string]float64
	quirk     func(key string, exp, now float64) (bool, bool)
	expiryFor func(exp, now float64) float64
}

func (s *n7zQuirkStore) AddIfAbsent(key string, exp, now float64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.quirk != nil {
		if r, hit := s.quirk(key, exp, now); hit {
			return r, nil
		}
	}
	if s.m == nil {
		s.m = map[string]float64{}
	}
	if held, has := s.m[key]; has && now < held {
		return false, nil
	}
	if s.expiryFor != nil {
		exp = s.expiryFor(exp, now)
	}
	s.m[key] = exp
	return true, nil
}

func n7zRunStore(mk func() DpopReplayStore) []string {
	f, err := RunDpopReplayStoreConformance(mk)
	if err != nil {
		panic(err)
	}
	return f
}

func TestN7zDpopConformanceRunnerExactInputs(t *testing.T) {
	// the runner adds "b" at second 101: a store that mishandles exactly that call is caught
	f := n7zRunStore(func() DpopReplayStore {
		return &n7zQuirkStore{quirk: func(k string, _, now float64) (bool, bool) { return false, k == "b" && now == 101 }}
	})
	if len(f) != 1 || f[0] != "a different key is independent" {
		t.Errorf("b at 101: %v", f)
	}
	// a store that dates every entry from the call's own clock (now + 100) is only correct if "c" is first added at second 100
	f = n7zRunStore(func() DpopReplayStore {
		return &n7zQuirkStore{expiryFor: func(_, now float64) float64 { return now + 100 }}
	})
	if len(f) != 0 {
		t.Errorf("clock-dated store: %v", f)
	}
	// the race key is added with expiry 200: a store that refuses that exact expiry shows no winner
	f = n7zRunStore(func() DpopReplayStore {
		return &n7zQuirkStore{quirk: func(k string, exp, _ float64) (bool, bool) { return false, k == "race" && exp == 200 }}
	})
	if len(f) != 1 || f[0] != "16 concurrent adds of one key: exactly one wins (got 0)" {
		t.Errorf("race at 200: %v", f)
	}
}

type n7zCountErrStore struct{ n atomic.Int64 }

func (s *n7zCountErrStore) AddIfAbsent(string, float64, float64) (bool, error) {
	return false, fmt.Errorf("e%d", s.n.Add(1))
}

// The first store error is the one reported, not the last.
func TestN7zDpopConformanceRunnerReportsTheFirstError(t *testing.T) {
	_, err := RunDpopReplayStoreConformance(func() DpopReplayStore { return &n7zCountErrStore{} })
	if err == nil || err.Error() != "e1" {
		t.Fatalf("%v", err)
	}
}

func TestN7zDpopNonceIssueEdges(t *testing.T) {
	iss, err := NewDpopNonceIssuer(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	at := func(f float64) *float64 { return &f }
	negInf := at(-1 / zeroF())
	if tok, err := iss.Issue(negInf); tok != "" || err == nil || !strings.Contains(err.Error(), "cannot be converted to a BigInt") {
		t.Errorf("-Infinity: %q %v", tok, err)
	}
	if tok, err := iss.Issue(at(1.5)); tok != "" || err == nil {
		t.Errorf("1.5: %q %v", tok, err)
	}
	two63 := 9223372036854775808.0
	tok, err := iss.Issue(&two63)
	if err != nil || tok == "" || !iss.Check(tok, &two63) {
		t.Errorf("2^63 is in range: %q %v", tok, err)
	}
}

func zeroF() float64 { return 0 }

func TestN7zDpopUnsupportedKeyType(t *testing.T) {
	alg, err := DpopAlgForJwk(map[string]any{"kty": "oct"})
	if alg != "" || n7zCodeOf(err) != "unsupported_key" || !strings.Contains(err.Error(), "unsupported key type 'oct' for DPoP") {
		t.Fatalf("%q %v", alg, err)
	}
}

func n7zEdJwks() (priv, pub map[string]any) {
	seed := bytes.Repeat([]byte{7}, 32)
	x := n7zB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x, "d": n7zB64(seed)}, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x}
}

func TestN7zDpopCreateProofFailuresReturnNoToken(t *testing.T) {
	priv, pub := n7zEdJwks()
	if tok, err := CreateDpopProof(CreateDpopProofInput{Method: "GET", URL: "https://rs.example/r", PrivateKey: priv, PublicJwk: map[string]any{"kty": "oct"}}); tok != "" || err == nil {
		t.Errorf("unsupported key: %q %v", tok, err)
	}
	if tok, err := CreateDpopProof(CreateDpopProofInput{Method: "GET", URL: "not a url", PrivateKey: priv, PublicJwk: pub}); tok != "" || err == nil {
		t.Errorf("bad url: %q %v", tok, err)
	}
}

func TestN7zDpopSignKeyChecks(t *testing.T) {
	const edMsg = "Invalid key for this operation, its asymmetricKeyType must be ed25519 or ed448"
	sign := func(alg string, jwk map[string]any) ([]byte, error) { return dpopSign(alg, jwk, []byte("in")) }
	d := func(n int) string { return n7zB64(bytes.Repeat([]byte{3}, n)) }
	if sig, err := sign("EdDSA", map[string]any{"kty": "OKP", "crv": "Ed25519", "d": d(32)}); err != nil || len(sig) != 64 {
		t.Errorf("Ed25519: %d %v", len(sig), err)
	}
	if sig, err := sign("EdDSA", map[string]any{"kty": "OKP", "crv": "Ed448", "d": d(57)}); err != nil || len(sig) != 114 {
		t.Errorf("Ed448: %d %v", len(sig), err)
	}
	for name, jwk := range map[string]map[string]any{
		"ed25519 key type": {"kty": "EC", "crv": "Ed25519", "d": d(32)},
		"ed25519 curve":    {"kty": "OKP", "crv": "X", "d": d(32)},
		"ed25519 seed":     {"kty": "OKP", "crv": "Ed25519", "d": d(16)},
		"ed448 key type":   {"kty": "EC", "crv": "Ed448", "d": d(57)},
		"ed448 curve":      {"kty": "OKP", "crv": "X", "d": d(57)},
		"ed448 seed":       {"kty": "OKP", "crv": "Ed448", "d": d(32)},
	} {
		if sig, err := sign("EdDSA", jwk); err == nil || err.Error() != edMsg || sig != nil {
			t.Errorf("%s: %v %v", name, sig, err)
		}
	}
	const ecMsg = "Invalid key for this operation, its asymmetricKeyType must be ec"
	for name, jwk := range map[string]map[string]any{
		"wrong curve": {"kty": "EC", "crv": "P-384", "d": d(32)},
		"wrong type":  {"kty": "OKP", "crv": "P-256", "d": d(32)},
	} {
		if _, err := sign("ES256", jwk); err == nil || err.Error() != ecMsg {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := sign("ES256", map[string]any{"kty": "EC", "crv": "P-256", "d": d(31)}); err == nil {
		t.Error("a short EC scalar is refused")
	}
	if _, err := sign("ES256", map[string]any{"kty": "EC", "crv": "P-256", "d": d(32)}); err != nil {
		t.Errorf("a valid EC scalar signs: %v", err)
	}
	if _, err := sign("EdDSA", map[string]any{"kty": "OKP", "crv": "Ed25519", "d": ""}); err == nil || err.Error() != `private JWK member "d" missing` {
		t.Errorf("empty d: %v", err)
	}
	if _, err := sign("PS256", map[string]any{"kty": "EC", "d": d(32)}); err == nil || err.Error() != "Invalid key for this operation, its asymmetricKeyType must be rsa" {
		t.Errorf("rsa key type: %v", err)
	}
	if _, err := sign("PS256", map[string]any{"kty": "RSA", "d": d(32)}); err == nil || err.Error() != `private JWK member "n" missing` {
		t.Errorf("missing n: %v", err)
	}
	if _, err := sign("HS256", map[string]any{"d": d(32)}); err == nil || err.Error() != "unsupported DPoP alg" {
		t.Errorf("unknown alg: %v", err)
	}
	if _, err := sign("EdDSA", map[string]any{"kty": "OKP"}); err == nil || err.Error() != "JSON Web Key for this operation be a private JWK" {
		t.Errorf("public key: %v", err)
	}
}

func n7zRsaJwk(t *testing.T, bits int) map[string]any {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	if k.N.BitLen() != bits {
		t.Fatalf("modulus has %d bits, want %d", k.N.BitLen(), bits)
	}
	return map[string]any{"kty": "RSA", "n": n7zB64(k.N.Bytes()), "e": n7zB64(big.NewInt(int64(k.E)).Bytes()),
		"d": n7zB64(k.D.Bytes()), "p": n7zB64(k.Primes[0].Bytes()), "q": n7zB64(k.Primes[1].Bytes())}
}

func TestN7zDpopPS256KeyChecks(t *testing.T) {
	small := n7zRsaJwk(t, 2047)
	if _, err := dpopSign("PS256", small, []byte("in")); err == nil || err.Error() != "PS256 requires key modulusLength to be 2048 bits or larger" {
		t.Errorf("a 2047-bit modulus: %v", err)
	}
	good := n7zRsaJwk(t, 2048)
	if sig, err := dpopSign("PS256", good, []byte("in")); err != nil || len(sig) != 256 {
		t.Errorf("a 2048-bit key signs: %d %v", len(sig), err)
	}
	bad := map[string]any{}
	for k, v := range good {
		bad[k] = v
	}
	bad["d"] = n7zB64([]byte{1, 2, 3})
	if sig, err := dpopSign("PS256", bad, []byte("in")); err == nil || sig != nil {
		t.Errorf("an inconsistent private exponent is refused: %d %v", len(sig), err)
	}
	huge := map[string]any{}
	for k, v := range good {
		huge[k] = v
	}
	huge["e"] = n7zB64([]byte{1, 0, 0, 0, 0, 0})
	if _, err := dpopSign("PS256", huge, []byte("in")); err == nil || err.Error() != "unsupported RSA exponent" {
		t.Errorf("a huge exponent: %v", err)
	}
}

// A proof without htu is refused with the htu code.
func TestN7zDpopVerifyRefusesAProofWithoutHtu(t *testing.T) {
	priv, pub := n7zEdJwks()
	enc := func(v any) string { b, _ := json.Marshal(v); return n7zB64(b) }
	input := enc(map[string]any{"typ": "dpop+jwt", "alg": "EdDSA", "jwk": pub}) + "." + enc(map[string]any{"htm": "GET", "iat": 1800000000, "jti": "j1"})
	sig, err := dpopSign("EdDSA", priv, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	now := 1800000001.0
	no := false
	_, err = VerifyDpopProof(input+"."+n7zB64(sig), VerifyDpopProofOptions{Method: "GET", URL: "https://rs.example/r", NowSec: &now, RequireReplayStore: &no})
	if n7zCodeOf(err) != "htu" || !strings.Contains(err.Error(), "htu is missing or not a string") {
		t.Fatalf("%v", err)
	}
}

func n7zGoodProof(t *testing.T, iat float64) string {
	t.Helper()
	priv, pub := n7zEdJwks()
	jti := "j-1"
	proof, err := CreateDpopProof(CreateDpopProofInput{Method: "GET", URL: "https://rs.example/r", PrivateKey: priv, PublicJwk: pub, Iat: &iat, Jti: &jti})
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestN7zDpopVerifyRefusesAnUnparsableRequestUrl(t *testing.T) {
	proof := n7zGoodProof(t, 1800000000)
	now := 1800000001.0
	no := false
	if _, err := VerifyDpopProof(proof, VerifyDpopProofOptions{Method: "GET", URL: "not a url", NowSec: &now, RequireReplayStore: &no}); err == nil {
		t.Fatal("an unparsable URL is an error")
	}
}

// The replay entry lives until iat + maxAge + skew.
func TestN7zDpopReplayEntryExpiry(t *testing.T) {
	proof := n7zGoodProof(t, 1800000000)
	now, maxAge := 1800000001.0, 60.0
	var gotKey string
	var gotExp, gotNow float64
	store := &n7zQuirkStore{quirk: func(k string, exp, n float64) (bool, bool) { gotKey, gotExp, gotNow = k, exp, n; return true, true }}
	res, err := VerifyDpopProof(proof, VerifyDpopProofOptions{Method: "GET", URL: "https://rs.example/r", NowSec: &now, MaxAgeSec: &maxAge, ReplayStore: store})
	if err != nil {
		t.Fatal(err)
	}
	if gotExp != 1800000000+60+DpopClockSkewSec || gotNow != now || gotKey != res.Jkt+".j-1" {
		t.Fatalf("key %q exp %v now %v", gotKey, gotExp, gotNow)
	}
}

func TestN7zMtlsInputs(t *testing.T) {
	if m, err := MtlsCnf(5.0); m != nil || err == nil || err.Error() != "certificate must be DER bytes or a PEM string" {
		t.Errorf("MtlsCnf: %v %v", m, err)
	}
	if s, err := MtlsThumbprint(5.0); s != "" || n7zCodeOf(err) != "cert" || !strings.Contains(err.Error(), "not an X.509 certificate: unsupported input") {
		t.Errorf("unsupported input: %q %v", s, err)
	}
	// a well-formed ASN.1 SEQUENCE that is not a certificate
	if s, err := MtlsThumbprint([]byte{0x30, 0x00}); s != "" || n7zCodeOf(err) != "cert" {
		t.Errorf("not a certificate: %q %v", s, err)
	}
}

func TestN7zLeafHolderOfAnArrayLikeChain(t *testing.T) {
	jwk, err := LeafHolderJwk(map[string]any{"cap_chain": map[string]any{"length": 2.0, "0": map[string]any{"holder": "A"}, "1": map[string]any{"holder": "B"}}})
	if err != nil || jwk["x"] != "B" {
		t.Fatalf("%v %v", jwk, err)
	}
}
