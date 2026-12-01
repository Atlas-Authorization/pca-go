package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

func avkSelfSigned(t *testing.T, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "avk"}, NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestPemToDerRefusesEmptyBody(t *testing.T) {
	_, err := PemToDer("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
	if err == nil || err.Error() != "pemToDer: no certificate found" {
		t.Fatalf("err = %v", err)
	}
}

func TestEcdsaP256PublicKeyRefusesWrongLength(t *testing.T) {
	_, err := EcdsaP256PublicKey(make([]byte, 10))
	if err == nil || err.Error() != "invalid Point, expected length of 33, or uncompressed 65, got 10" {
		t.Fatalf("err = %v", err)
	}
}

func TestDecodeIssuerChainHeaderRefusesNonUTF8Escape(t *testing.T) {
	s, err := DecodeIssuerChainHeader("%ff%fe")
	if s != "" || err == nil || err.Error() != "URI malformed" {
		t.Fatalf("got %q, %v", s, err)
	}
}

// A non-finite clock skew counts as 0: NaN does not poison the window check, infinity does not widen it.
func TestVerifyX5cChainNonFiniteSkewIsZero(t *testing.T) {
	now := time.Now()
	b64, pemText := avkSelfSigned(t, now.Add(-time.Hour), now.Add(time.Hour))
	r := VerifyX5cChain([]any{b64}, []string{pemText}, nil, now.UnixMilli(), math.NaN())
	if strings.Contains(r.Reason, "validity window") {
		t.Fatalf("NaN skew refused a valid certificate: %q", r.Reason)
	}
	b64, pemText = avkSelfSigned(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	for _, skew := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		r = VerifyX5cChain([]any{b64}, []string{pemText}, nil, now.UnixMilli(), skew)
		if r.Ok || !strings.Contains(r.Reason, "outside its validity window") {
			t.Fatalf("skew %v: %+v", skew, r)
		}
	}
}
