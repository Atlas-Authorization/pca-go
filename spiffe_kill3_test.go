package pca

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"
)

// A zero Now means the current time.
func TestN6vSpiffeX509NowDefaultsToClock(t *testing.T) {
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	o := l13Opts(ca.der)
	o.Now = time.Time{}
	if s, err := VerifyX509Svid(l13Pem(leaf), o); err != nil || s == nil {
		t.Fatalf("an unset Now is the current time: %v", err)
	}
}

// A trust-bundle authority's pathLenConstraint counts the intermediates below it: 0 allows a leaf directly, not an intermediate.
func TestN6vSpiffeBundleAuthorityPathLen(t *testing.T) {
	root := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, 0, l13Day())
	leaf, _ := l13MakeLeaf(t, root, elliptic.P256())
	if s, err := VerifyX509Svid(l13Pem(leaf), l13Opts(root.der)); err != nil || s == nil {
		t.Fatalf("a leaf issued directly by a pathLen 0 authority: %v", err)
	}
	mid := l13MakeCa(t, "Mid", l13Key(t, elliptic.P256()), root, -1, l13Day())
	leaf2, _ := l13MakeLeaf(t, mid, elliptic.P256())
	_, err := VerifyX509Svid([]string{l13Pem(leaf2), l13Pem(mid.der)}, l13Opts(root.der))
	l13WantCode(t, "an intermediate under a pathLen 0 authority", err, "chain_path_len", "trust bundle authority pathLenConstraint exceeded")
}

func n6vRsaSvid(t *testing.T) (*X509Svid, *rsa.PrivateKey) {
	t.Helper()
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	l13Serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(l13Serial), Subject: pkix.Name{CommonName: "workload"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{{Scheme: "spiffe", Host: "example.org", Path: "/w"}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := VerifyX509Svid(l13Pem(der), l13Opts(ca.der))
	if err != nil {
		t.Fatal(err)
	}
	return s, key
}

func TestN6vSpiffeRsaHolderProof(t *testing.T) {
	s, key := n6vRsaSvid(t)
	holder := l13HolderKey(t)
	d := sha256.Sum256(HolderBindingMessage(s.SpiffeID.ID, holder))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	if h, err := SvidToHolder(s, holder, SvidToHolderOptions{Proof: B64u(sig)}); err != nil || h.Holder != holder {
		t.Errorf("a valid RSA proof: %+v %v", h, err)
	}
	bad := append([]byte(nil), sig...)
	bad[len(bad)-1] ^= 1
	_, err = SvidToHolder(s, holder, SvidToHolderOptions{Proof: B64u(bad)})
	l13WantCode(t, "a forged RSA proof", err, "holder_binding_failed", "opts.proof does not verify under the X.509-SVID key")
}

func TestN6vSpiffeHolderKeyErrorsCarryNoKey(t *testing.T) {
	for name, in := range map[string]any{"short bytes": []byte{1, 2, 3}, "not base64url": "!!", "not text": 5} {
		if got, err := spiffeNormalizeHolderKey(in); err == nil || got != "" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestN6vSpiffeRevocationSnapshotFields(t *testing.T) {
	if _, err := spiffeRevSnapshotOf(map[string]any{"tokenHashes": 5.0}); err == nil {
		t.Error("tokenHashes must be an array of strings")
	}
	if _, err := spiffeRevSnapshotOf(map[string]any{"tokenHashes": []any{5.0}}); err == nil {
		t.Error("tokenHashes entries must be strings")
	}
	if snap, err := spiffeRevSnapshotOf(map[string]any{"tokenHashes": []any{"h"}}); err != nil || !snap.tokenHashes["h"] {
		t.Errorf("a valid token hash list: %+v %v", snap, err)
	}
}

func TestN6vSpiffeRevocationFailureDoesNotRevoke(t *testing.T) {
	s, err := NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{Fetch: func() (any, error) { return nil, errors.New("boom") },
		RefreshMs: 1000, MaxStaleMs: 2000, Now: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err := s.X509(X509RevocationSubject{}); err == nil || revoked {
		t.Errorf("an unavailable list reports an error and not a revocation: %v %v", revoked, err)
	}
}

// With no clock given, the sources use the real one.
func TestN6vSpiffeSourcesDefaultClock(t *testing.T) {
	rev, err := NewSpiffeRevocationSource(SpiffeRevocationSourceOptions{Fetch: func() (any, error) { return map[string]any{}, nil }, RefreshMs: 1000, MaxStaleMs: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if err := rev.EnsureFresh(); err != nil {
		t.Errorf("revocation source: %v", err)
	}
	b, err := NewSpiffeTrustBundleSource(SpiffeTrustBundleSourceOptions{RefreshMs: 1000, MaxStaleMs: 2000, Fetch: func() (any, error) {
		return map[string]any{"jwks": map[string]any{"keys": []any{map[string]any{"kty": "oct"}}}, "x509Authorities": []any{}}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.current(); err != nil {
		t.Errorf("trust bundle source: %v", err)
	}
}
