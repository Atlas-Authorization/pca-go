package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math"
	"math/big"
	"net/url"
	"testing"
	"time"
)

// The first extension wrapper wins; a later one is not read.
func TestP3xSpiffeFirstExtensionWrapperWins(t *testing.T) {
	bc := l7zDer(0x30, l7zDer(0x01, []byte{0xff}))
	first := l7zDer(0xa3, l7zDer(0x30, l7zExt(l7zOidBC, nil, bc)))
	second := l7zDer(0xa3, l7zDer(0x30))
	tbs := l7zDer(0x30, l7zDer(0x02, []byte{1}), first, second)
	f, err := spiffeReadCertFacts(l7zDer(0x30, tbs))
	if err != nil || !f.isCA {
		t.Fatalf("first wrapper: %+v %v", f, err)
	}
}

// Only the keyCertSign bit (0x04) of the first key usage byte sets keyCertSign.
func TestP3xSpiffeKeyCertSignIsExactlyBit04(t *testing.T) {
	f, err := spiffeReadCertFacts(l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x03, []byte{0x00, 0x01}))))
	if err != nil || !f.keyUsagePresent || f.keyCertSign {
		t.Fatalf("key usage 0x01: %+v %v", f, err)
	}
}

func TestP3xSpiffeTrailingSlashMessage(t *testing.T) {
	_, err := ParseSpiffeID("spiffe://example.org/x/")
	l13WantCode(t, "trailing slash", err, "invalid_path", "SPIFFE ID path must not end with a trailing slash")
}

func TestP3xSpiffeJoseErrCodesMore(t *testing.T) {
	cases := map[string]string{
		"multiple matching keys": "ERR_JWKS_MULTIPLE_MATCHING_KEYS",
		"value not allowed":      "ERR_JOSE_ALG_NOT_ALLOWED",
	}
	for msg, want := range cases {
		c, m := l13CodeOf(spiffeJoseErr(&JOSEError{Kind: "invalid", Msg: msg}))
		if c != want || m != msg {
			t.Errorf("%q: %q %q, want %q", msg, c, m, want)
		}
	}
	plain := errors.New("plain")
	if got := spiffeJoseErr(plain); got != plain {
		t.Errorf("a non-JOSE error is returned as it is: %v", got)
	}
}

func p3xLeafWithExtensions(t *testing.T, ext []pkix.Extension) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "workload"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		URIs:                  []*url.URL{{Scheme: "spiffe", Host: "example.org", Path: "/w"}},
		ExtraExtensions:       ext,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A single unknown critical extension refuses the leaf.
func TestP3xSpiffeLeafUnknownCriticalExtension(t *testing.T) {
	der := p3xLeafWithExtensions(t, []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}}})
	_, err := ParseX509Svid(der)
	l13WantCode(t, "unknown critical", err, "unsupported_critical_extension", "certificate has an unsupported critical extension (2a0304)")
	ok := p3xLeafWithExtensions(t, []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: false, Value: []byte{0x05, 0x00}}})
	if s, err := ParseX509Svid(ok); err != nil || s == nil {
		t.Errorf("a non-critical unknown extension is fine: %v", err)
	}
}

// The trust-bundle authority is checked at the exact second, with no skew.
func TestP3xSpiffeAuthorityValidityHasNoSkew(t *testing.T) {
	end := time.Now().Add(30 * time.Minute).Truncate(time.Second)
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, end)
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	o := l13Opts(ca.der)
	o.Now = end.Add(time.Millisecond)
	_, err := VerifyX509Svid(l13Pem(leaf), o)
	l13WantCode(t, "authority one millisecond past its end", err, "chain_expired", "the trust bundle authority is not within its validity period")
	o.Now = end
	if s, err := VerifyX509Svid(l13Pem(leaf), o); err != nil || s == nil {
		t.Errorf("authority at its last second: %v", err)
	}
}

func TestP3xSpiffeIDForHolderUnverifiedReturnsEmpty(t *testing.T) {
	got, err := SpiffeIDForHolder("not an svid", "holder", SvidToHolderOptions{})
	if err == nil || got != "" {
		t.Errorf("unverified svid: %q %v", got, err)
	}
	got, err = SpiffeIDForHolder(&X509Svid{}, "holder", SvidToHolderOptions{})
	if err == nil || got != "" {
		t.Errorf("unverified x509 svid: %q %v", got, err)
	}
}

func TestP3xSpiffeCheckWindowsRefusesInfinity(t *testing.T) {
	inf := math.Inf(1)
	cases := [][2]float64{{inf, inf}, {1, inf}, {math.NaN(), 5}, {1, math.NaN()}}
	for _, c := range cases {
		if err := spiffeCheckWindows(c[0], c[1], "x"); err == nil {
			t.Errorf("windows %v accepted", c)
		}
	}
	if err := spiffeCheckWindows(1, 1, "x"); err != nil {
		t.Errorf("equal finite windows: %v", err)
	}
}

func p3xBundle() map[string]any {
	return map[string]any{
		"jwks":            map[string]any{"keys": []any{map[string]any{"kty": "oct"}}},
		"x509Authorities": []any{"pem"},
	}
}

// A snapshot younger than RefreshMs is not fetched again.
func TestP3xSpiffeTrustBundleRefreshAge(t *testing.T) {
	now := 100.0
	fetches := 0
	s, err := NewSpiffeTrustBundleSource(SpiffeTrustBundleSourceOptions{
		Fetch:      func() (any, error) { fetches++; return p3xBundle(), nil },
		RefreshMs:  1000,
		MaxStaleMs: 2000,
		Now:        func() float64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.X509Roots(); err != nil || fetches != 1 {
		t.Fatalf("first: %v %d", err, fetches)
	}
	now = 1000
	if _, err := s.X509Roots(); err != nil || fetches != 1 {
		t.Fatalf("age 900 of 1000: %v %d fetches", err, fetches)
	}
	now = 1200
	if _, err := s.X509Roots(); err != nil || fetches != 2 {
		t.Fatalf("age 1100: %v %d fetches", err, fetches)
	}
}

// A clock that yields no usable age leaves the source refusing, with no recorded failure.
func TestP3xSpiffeTrustBundleUnusableAge(t *testing.T) {
	calls := 0
	s, err := NewSpiffeTrustBundleSource(SpiffeTrustBundleSourceOptions{
		Fetch:      func() (any, error) { return p3xBundle(), nil },
		RefreshMs:  1000,
		MaxStaleMs: 2000,
		Now: func() float64 {
			calls++
			if calls == 1 {
				return 0
			}
			return math.NaN()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	roots, err := s.X509Roots()
	l13WantCode(t, "no usable age", err, "trust_bundle_unavailable", "no trust bundle available")
	if roots != nil {
		t.Errorf("roots: %v", roots)
	}
}

func TestP3xSpiffeRevocationSnapshotAge(t *testing.T) {
	now := 500.0
	s, err := NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{
		Fetch:      func() (any, error) { return map[string]any{}, nil },
		RefreshMs:  1000,
		MaxStaleMs: 1000,
		Now:        func() float64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	now = 1500
	if revoked, err := s.X509(X509RevocationSubject{}); err != nil || revoked {
		t.Errorf("a snapshot exactly MaxStaleMs old is usable: %v %v", revoked, err)
	}
	now = 1501
	if _, err := s.X509(X509RevocationSubject{}); err == nil {
		t.Error("a snapshot older than MaxStaleMs is refused")
	}
}

func TestP3xSpiffeRevocationCodedFetchErrorIsKept(t *testing.T) {
	s, err := NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{
		Fetch:      func() (any, error) { return "not an object", nil },
		RefreshMs:  1000,
		MaxStaleMs: 2000,
		Now:        func() float64 { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	l13WantCode(t, "malformed list", s.Refresh(), "revocation_unavailable", "revocation list must be an object")
}

func TestP3xSpiffeRevocationJwtFailureDoesNotRevoke(t *testing.T) {
	s, err := NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{
		Fetch:      func() (any, error) { return nil, errors.New("boom") },
		RefreshMs:  1000,
		MaxStaleMs: 2000,
		Now:        func() float64 { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err := s.Jwt(JwtRevocationSubject{}); err == nil || revoked {
		t.Errorf("an unavailable list reports an error and not a revocation: %v %v", revoked, err)
	}
}

// A clock tolerance of zero is a valid number.
func TestP3xSpiffeJwtZeroClockToleranceAccepted(t *testing.T) {
	key := l13Key(t, elliptic.P256())
	token := l13Es256Token(t, key, time.Now().Add(time.Hour).Unix())
	o := VerifyJwtSvidOptions{
		TrustDomain:    "example.org",
		Audience:       []string{"a"},
		ClockTolerance: 0.0,
		Key: func(map[string]any) (*JOSEKey, error) {
			return &JOSEKey{Kty: "EC", Crv: "P-256", EC: &key.PublicKey}, nil
		},
	}
	if s, err := VerifyJwtSvid(token, o); err != nil || s == nil {
		t.Fatalf("zero tolerance: %v", err)
	}
	o.ClockTolerance = -1.0
	_, err := VerifyJwtSvid(token, o)
	l13WantCode(t, "negative tolerance", err, "malformed_token", "verifyJwtSvid: clockTolerance must be a finite number >= 0")
}
