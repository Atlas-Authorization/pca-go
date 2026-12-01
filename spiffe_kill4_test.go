package pca

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// A leaf whose issuer name and key id match the signer but whose signature was made by another key is not signed by it.
func TestN6uSpiffeChainSignatureMustVerify(t *testing.T) {
	root := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	mid := l13MakeCa(t, "Mid", l13Key(t, elliptic.P256()), root, -1, l13Day())
	parent := *mid.cert
	parent.PublicKey = nil // CreateCertificate would otherwise insist the signing key is the parent's key
	forged := &l13Ca{key: l13Key(t, elliptic.P256()), cert: &parent, der: mid.der}
	leaf, _ := l13MakeLeaf(t, forged, elliptic.P256())
	_, err := VerifyX509Svid([]string{l13Pem(leaf), l13Pem(mid.der)}, l13Opts(root.der))
	l13WantCode(t, "forged leaf signature", err, "chain_signature", "certificate #0 is not signed by certificate #1")
}

// A trust-bundle authority is validated as a signer once it is found: one with no key usage extension is refused.
func TestN6uSpiffeBundleAuthorityNeedsKeyCertSign(t *testing.T) {
	key := l13Key(t, elliptic.P256())
	l13Serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(l13Serial), Subject: pkix.Name{CommonName: "NoKeyUsage"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: l13Day(), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ca := &l13Ca{key: key, cert: cert, der: der}
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	s, err := VerifyX509Svid(l13Pem(leaf), l13Opts(der))
	if s != nil {
		t.Errorf("an authority without keyCertSign must not admit: %+v", s)
	}
	l13WantCode(t, "authority without key usage", err, "chain_no_key_cert_sign", "trust bundle authority must have 'keyCertSign' set as key usage")
}

// When the SVID key cannot be read, no proof can verify under it.
func TestN6uSpiffeProofWithUnreadableSvidKey(t *testing.T) {
	s := &X509Svid{SpiffeID: SpiffeID{ID: "spiffe://example.org/w", TrustDomain: "example.org", Path: "/w"}, cert: &attCert{RawSPKI: []byte{0x01}}, verified: true}
	_, err := SvidToHolder(s, l13HolderKey(t), SvidToHolderOptions{Proof: B64u(make([]byte, 64))})
	l13WantCode(t, "proof under an unreadable key", err, "holder_binding_failed", "opts.proof does not verify under the X.509-SVID key")
}

// A bundle whose jwks is null is a failed fetch, with the reference's message, and is not cached as good.
func TestN6uTrustBundleNullJwksIsAFailedFetch(t *testing.T) {
	s := l13BundleSource(t, func() (any, error) {
		return map[string]any{"jwks": nil, "x509Authorities": []any{"pem"}}, nil
	})
	roots, err := s.X509Roots()
	l13WantCode(t, "null jwks", err, "trust_bundle_unavailable", "trust bundle fetch failed: Cannot read properties of null (reading 'keys')")
	if roots != nil {
		t.Errorf("roots: %v", roots)
	}
}

func TestN6uTrustBundleX509RootsReturnsTheAuthorities(t *testing.T) {
	s := l13BundleSource(t, func() (any, error) {
		return map[string]any{"jwks": map[string]any{"keys": []any{map[string]any{"kty": "oct"}}}, "x509Authorities": []any{"pem-a", "pem-b"}}, nil
	})
	roots, err := s.X509Roots()
	if err != nil || len(roots) != 2 || roots[0] != "pem-a" || roots[1] != "pem-b" {
		t.Fatalf("authorities: %v %v", roots, err)
	}
}

// The admission reason is the error code when there is one and "Error" otherwise.
func TestN6uSpiffeAdmissionReason(t *testing.T) {
	key := l13Key(t, elliptic.P256())
	token := l13Es256Token(t, key, time.Now().Add(time.Hour).Unix())
	r := SpiffeAdmissionEvidence(SpiffeEvidence{Kind: "jwt", Token: token, Jwt: VerifyJwtSvidOptions{TrustDomain: "example.org", Audience: []string{"a"}}}, l13HolderKey(t))
	if r.OK || r.Bound || r.Reason != "Error" {
		t.Errorf("an uncoded error: %+v", r)
	}
	r = SpiffeAdmissionEvidence(SpiffeEvidence{Kind: "jwt", Token: token, Jwt: VerifyJwtSvidOptions{Audience: []string{"a"}}}, l13HolderKey(t))
	if r.OK || r.Bound || r.Reason != "missing_trust_domain" {
		t.Errorf("a coded error: %+v", r)
	}
}
