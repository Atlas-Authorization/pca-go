package pca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func l13CodeOf(err error) (string, string) {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code, ce.Msg
	}
	return "", ""
}

func l13WantCode(t *testing.T, what string, err error, code, msg string) {
	t.Helper()
	c, m := l13CodeOf(err)
	if err == nil || c != code || m != msg {
		t.Errorf("%s: %v (code %q, msg %q), want %q %q", what, err, c, m, code, msg)
	}
}

// ---- a small PKI built with crypto/x509 ----------------------------------------------------------------------------------

type l13Ca struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

var l13Serial int64 = 1000

func l13Key(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func l13Pem(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// l13MakeCa makes a CA named name for key, signed by parent (nil: self-signed). pathLen < 0 leaves the constraint unset.
func l13MakeCa(t *testing.T, name string, key *ecdsa.PrivateKey, parent *l13Ca, pathLen int, notAfter time.Time) *l13Ca {
	t.Helper()
	l13Serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(l13Serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0}
	if pathLen < 0 {
		tpl.MaxPathLen = -1
	}
	signer, signerCert := key, tpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("CA %s: %v", name, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &l13Ca{key: key, cert: cert, der: der}
}

// l13MakeLeaf makes an X.509-SVID for spiffe://example.org/w signed by ca; it returns the DER and the leaf's key.
func l13MakeLeaf(t *testing.T, ca *l13Ca, curve elliptic.Curve) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	l13Serial++
	key := l13Key(t, curve)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(l13Serial), Subject: pkix.Name{CommonName: "workload"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{{Scheme: "spiffe", Host: "example.org", Path: "/w"}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	return der, key
}

func l13Opts(roots ...[]byte) VerifyX509SvidOptions {
	o := VerifyX509SvidOptions{TrustDomain: "example.org", Now: time.Now()}
	for _, r := range roots {
		o.Roots = append(o.Roots, l13Pem(r))
	}
	return o
}

func l13Day() time.Time { return time.Now().Add(24 * time.Hour) }

func TestL13X509ChainListShapes(t *testing.T) {
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	o := l13Opts(ca.der)
	const want = "spiffe://example.org/w"
	if s, err := VerifyX509Svid([]string{l13Pem(leaf), l13Pem(ca.der)}, o); err != nil || s == nil || s.SpiffeID.ID != want {
		t.Errorf("[]string chain: %v %v", s, err)
	}
	if s, err := VerifyX509Svid([][]byte{leaf, ca.der}, o); err != nil || s == nil || s.SpiffeID.ID != want {
		t.Errorf("[][]byte chain: %v %v", s, err)
	}
	if s, err := VerifyX509Svid([]any{l13Pem(leaf), l13Pem(ca.der)}, o); err != nil || s == nil || s.SpiffeID.ID != want {
		t.Errorf("[]any chain: %v %v", s, err)
	}
	_, err := VerifyX509Svid([]string{"junk"}, o)
	l13WantCode(t, "[]string junk", err, "malformed_certificate", "no PEM certificate found")
	_, err = VerifyX509Svid([][]byte{[]byte("junk")}, o)
	if c, _ := l13CodeOf(err); err == nil || c == "chain_empty" {
		t.Errorf("[][]byte junk: %v", err)
	}
	_, err = VerifyX509Svid(42, o)
	if err == nil || err.Error() != "chain must be PEM text or a list, got int" {
		t.Errorf("chain of an int: %v", err)
	}
}

func TestL13X509LeafIsNotItsOwnRoot(t *testing.T) {
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	_, err := VerifyX509Svid(l13Pem(leaf), l13Opts(leaf))
	l13WantCode(t, "leaf as root", err, "chain_untrusted_root", "a leaf certificate cannot be its own trust anchor")
	// a leaf alone is fine under the CA that signed it
	if s, err := VerifyX509Svid(l13Pem(leaf), l13Opts(ca.der)); err != nil || s == nil {
		t.Errorf("leaf under its CA: %v %v", s, err)
	}
}

// a chain that ends at a trust-bundle root is not searched for a signer again: the root's own path length is not charged for it
func TestL13X509ChainEndingAtRootSkipsSignerSearch(t *testing.T) {
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, 0, l13Day())
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	if s, err := VerifyX509Svid([]string{l13Pem(leaf), l13Pem(ca.der)}, l13Opts(ca.der)); err != nil || s == nil {
		t.Errorf("chain ending at a path-length-0 root: %v %v", s, err)
	}
}

// the first authority that signs the chain is used, not the last
func TestL13X509FirstSigningAuthorityWins(t *testing.T) {
	k := l13Key(t, elliptic.P256())
	valid := l13MakeCa(t, "Root", k, nil, -1, l13Day())
	expired := l13MakeCa(t, "Root", k, nil, -1, time.Now().Add(-time.Minute))
	leaf, _ := l13MakeLeaf(t, valid, elliptic.P256())
	if s, err := VerifyX509Svid(l13Pem(leaf), l13Opts(valid.der, expired.der)); err != nil || s == nil {
		t.Errorf("two authorities for one key: %v %v", s, err)
	}
}

func TestL13X509PathLenOfARootAboveAnIntermediate(t *testing.T) {
	root := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, 0, l13Day())
	inter := l13MakeCa(t, "Inter", l13Key(t, elliptic.P256()), root, -1, l13Day())
	leaf, _ := l13MakeLeaf(t, inter, elliptic.P256())
	_, err := VerifyX509Svid([]string{l13Pem(leaf), l13Pem(inter.der), l13Pem(root.der)}, l13Opts(root.der))
	l13WantCode(t, "path length", err, "chain_path_len", "signing certificate #2 pathLenConstraint exceeded")
}

// ---- SvidToHolder -------------------------------------------------------------------------------------------------------

func l13VerifiedSvid(t *testing.T, curve elliptic.Curve) (*X509Svid, *ecdsa.PrivateKey) {
	t.Helper()
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	leaf, key := l13MakeLeaf(t, ca, curve)
	s, err := VerifyX509Svid(l13Pem(leaf), l13Opts(ca.der))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return s, key
}

func l13HolderKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return B64u(pub)
}

func TestL13SvidToHolderNeedsAProofForAnotherKey(t *testing.T) {
	s, _ := l13VerifiedSvid(t, elliptic.P256())
	_, err := SvidToHolder(s, l13HolderKey(t), SvidToHolderOptions{})
	l13WantCode(t, "no proof", err, "holder_binding_failed",
		"the holder key is not the SVID key: opts.proof (a signature by the SVID key over holderBindingMessage) is required")
}

// a P-521 key signs 66-byte halves
func TestL13SvidToHolderP521Proof(t *testing.T) {
	s, key := l13VerifiedSvid(t, elliptic.P521())
	holder := l13HolderKey(t)
	d := sha256.Sum256(HolderBindingMessage(s.SpiffeID.ID, holder))
	r, ss, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 66)), ss.FillBytes(make([]byte, 66))...)
	h, err := SvidToHolder(s, holder, SvidToHolderOptions{Proof: B64u(sig)})
	if err != nil || h.Holder != holder || h.SpiffeID != s.SpiffeID.ID {
		t.Errorf("P-521 proof: %+v %v", h, err)
	}
}

func TestL13SvidToHolderJwtSvidGates(t *testing.T) {
	id, err := ParseSpiffeID("spiffe://example.org/w")
	if err != nil {
		t.Fatal(err)
	}
	holder := l13HolderKey(t)
	unverified := &JwtSvid{SpiffeID: id, Claims: map[string]any{}}
	_, err = SvidToHolder(unverified, holder, SvidToHolderOptions{AcceptUnboundJwtHolder: true})
	if c, _ := l13CodeOf(err); c != "unverified_svid" {
		t.Errorf("unverified JWT-SVID: %v", err)
	}
	_, err = SvidToHolder((*JwtSvid)(nil), holder, SvidToHolderOptions{})
	if c, _ := l13CodeOf(err); c != "unverified_svid" {
		t.Errorf("nil JWT-SVID: %v", err)
	}
	verified := &JwtSvid{SpiffeID: id, Claims: map[string]any{}, verified: true}
	_, err = SvidToHolder(verified, nil, SvidToHolderOptions{AcceptUnboundJwtHolder: true})
	l13WantCode(t, "no holder key", err, "invalid_holder_key", "a JWT-SVID has no key of its own: pass holderKey")
}

// ---- JWT-SVID ------------------------------------------------------------------------------------------------------------

func l13Es256Token(t *testing.T, key *ecdsa.PrivateKey, exp int64) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return B64u(b)
	}
	in := enc(map[string]any{"alg": "ES256", "typ": "JWT"}) + "." + enc(map[string]any{"sub": "spiffe://example.org/w", "aud": []string{"a"}, "exp": exp})
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + B64u(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func TestL13JwtSvidClockDefaultsToNow(t *testing.T) {
	key := l13Key(t, elliptic.P256())
	token := l13Es256Token(t, key, 1_000_000_000)
	o := VerifyJwtSvidOptions{TrustDomain: "example.org", Audience: []string{"a"},
		Key: func(map[string]any) (*JOSEKey, error) { return &JOSEKey{Kty: "EC", Crv: "P-256", EC: &key.PublicKey}, nil }}
	o.CurrentDate = time.Unix(999_999_000, 0)
	if s, err := VerifyJwtSvid(token, o); err != nil || s == nil || s.SpiffeID.ID != "spiffe://example.org/w" {
		t.Fatalf("token before its expiry: %v %v", s, err)
	}
	o.CurrentDate = time.Time{}
	_, err := VerifyJwtSvid(token, o)
	if c, _ := l13CodeOf(err); c != "ERR_JWT_EXPIRED" {
		t.Errorf("token long expired on the wall clock: %v", err)
	}
}

func TestL13SpiffeJoseErrCodes(t *testing.T) {
	cases := map[string]string{"malformed JWKS": "ERR_JWKS_INVALID", "key not recognized": "ERR_JOSE_NOT_SUPPORTED",
		"Unsupported kty": "ERR_JOSE_NOT_SUPPORTED", "JWT bad shape": "ERR_JWT_INVALID", "something else": "ERR_JWS_INVALID"}
	for msg, want := range cases {
		c, m := l13CodeOf(spiffeJoseErr(&JOSEError{Kind: "invalid", Msg: msg}))
		if c != want || m != msg {
			t.Errorf("%q: %q %q, want %q", msg, c, m, want)
		}
	}
	other := &JOSEError{Kind: "other", Msg: "x"}
	if got := spiffeJoseErr(other); got != error(other) {
		t.Errorf("an unclassified error is returned as it is: %v", got)
	}
}

// ---- certificate facts ---------------------------------------------------------------------------------------------------

func TestL13SpiffeFactsOfMalformedBoolean(t *testing.T) {
	bad := l7zCert(l7zExt(l7zOidBC, nil, l7zDer(0x30, l7zDer(0x01, []byte{0xff, 0xff}))))
	_, err := spiffeFactsOf(&attCert{Raw: bad})
	l13WantCode(t, "malformed BOOLEAN", err, "malformed_certificate", "cannot parse certificate: malformed BOOLEAN")
}

func TestL13SpiffeValidateSignerUnreadable(t *testing.T) {
	f, err := spiffeValidateSigner(&attCert{Raw: []byte{0x31, 0x00}}, "signing certificate #1")
	if err == nil || f != nil {
		t.Errorf("unreadable signer: %v %v", f, err)
	}
}

func TestL13SpiffeSerialHexAndNormSerial(t *testing.T) {
	for in, want := range map[string]string{"\x00\x00": "00", "\x01": "01", "\x00\xab": "AB", "\x01\x00\x00": "010000"} {
		if got := spiffeSerialHex(&attCert{Serial: []byte(in)}); got != want {
			t.Errorf("serial % x: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"": "", "00": "0", "00:00": "0", "0a:bc": "ABC", "ab": "AB"} {
		if got := spiffeNormSerial(in); got != want {
			t.Errorf("normSerial %q: %q, want %q", in, got, want)
		}
	}
}

// ---- trust bundle and revocation sources ---------------------------------------------------------------------------------

func l13BundleSource(t *testing.T, fetch func() (any, error)) *SpiffeTrustBundleSource {
	t.Helper()
	s, err := NewSpiffeTrustBundleSource(SpiffeTrustBundleSourceOptions{Fetch: fetch, RefreshMs: 1000, MaxStaleMs: 2000, Now: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestL13TrustBundleSourceNeedsFetch(t *testing.T) {
	_, err := NewSpiffeTrustBundleSource(SpiffeTrustBundleSourceOptions{RefreshMs: 1000, MaxStaleMs: 2000})
	l13WantCode(t, "no fetch", err, "trust_bundle_unavailable", "createTrustBundleSource requires `fetch`")
	_, err = NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{RefreshMs: 1000, MaxStaleMs: 2000})
	l13WantCode(t, "no fetch (revocation)", err, "revocation_unavailable", "createRevocationSource requires `fetch`")
}

func TestL13TrustBundleSourceEmptyListsAreInvalid(t *testing.T) {
	s := l13BundleSource(t, func() (any, error) {
		return map[string]any{"jwks": map[string]any{"keys": []any{}}, "x509Authorities": []any{}}, nil
	})
	_, err := s.X509Roots()
	l13WantCode(t, "empty bundle", err, "trust_bundle_invalid", "fetched trust bundle has no authorities")
}

func TestL13TrustBundleSourceFetchFailureIsReported(t *testing.T) {
	s := l13BundleSource(t, func() (any, error) { return nil, errors.New("down") })
	_, err := s.JwtKey(map[string]any{})
	l13WantCode(t, "JwtKey", err, "trust_bundle_unavailable", "trust bundle fetch failed: down")
}

func TestL13TrustBundleSourceEmptyAuthorityList(t *testing.T) {
	s := l13BundleSource(t, func() (any, error) {
		return map[string]any{"jwks": map[string]any{"keys": []any{map[string]any{"kty": "oct"}}}, "x509Authorities": []any{}}, nil
	})
	roots, err := s.X509Roots()
	l13WantCode(t, "no authorities", err, "trust_bundle_invalid", "trust bundle has no X.509 authorities")
	if roots != nil {
		t.Errorf("roots: %v", roots)
	}
}

func TestL13RevocationSourceFetchFailureIsReported(t *testing.T) {
	s, err := NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{Fetch: func() (any, error) { return nil, errors.New("boom") },
		RefreshMs: 1000, MaxStaleMs: 2000, Now: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	l13WantCode(t, "EnsureFresh", s.EnsureFresh(), "revocation_unavailable", "revocation fetch failed: boom")
	l13WantCode(t, "Refresh", s.Refresh(), "revocation_unavailable", "revocation fetch failed: boom")
	_, err = s.X509(X509RevocationSubject{})
	l13WantCode(t, "X509", err, "revocation_unavailable", "revocation fetch failed: boom")
}
