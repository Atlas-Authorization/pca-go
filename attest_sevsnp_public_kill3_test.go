package pca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func p8xP256CertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1_000_000, 0), NotAfter: time.Unix(2_000_000_000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// a VCEK on another curve is refused with the curve named
func TestP8xExtractVcekPublicKeyWrongCurve(t *testing.T) {
	_, _, err := ExtractVcekPublicKey(p8xP256CertDER(t))
	if err == nil || err.Error() != "VCEK is not EC secp384r1: public key is not on P-384 (got P-256)" {
		t.Fatalf("got %v", err)
	}
}

// a certificate whose key algorithm is unknown fails with the key decoder's own error
func TestP8xExtractVcekPublicKeyUnknownKeyAlgorithm(t *testing.T) {
	der := p8xP256CertDER(t)
	ecOID := []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}
	i := bytes.Index(der, ecOID)
	if i < 0 {
		t.Fatal("the id-ecPublicKey OID is in the certificate")
	}
	der[i+6] = 0x7F
	_, _, err := ExtractVcekPublicKey(der)
	if err == nil || err.Error() != "error:1E08010C:DECODER routines::unsupported" {
		t.Fatalf("got %v", err)
	}
}

// without an injected Fetch the KDS is fetched over HTTP from the configured base, with the chip id and the four SPL bytes
func TestP8xFetchVcekFromKdsDefaultsToHTTP(t *testing.T) {
	var path, query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, query = r.URL.Path, r.URL.RawQuery
		_, _ = w.Write([]byte("der"))
	}))
	defer srv.Close()
	base := srv.URL + "/vcek/v1"
	body, err := FetchVcekFromKds([]byte{1, 0xab}, 0x0102030405060708, KdsOptions{BaseURL: &base})
	if err != nil || string(body) != "der" {
		t.Fatalf("got %q %v", body, err)
	}
	if path != "/vcek/v1/Milan/01ab" || query != "blSPL=8&teeSPL=7&snpSPL=2&ucodeSPL=1" {
		t.Fatalf("requested %q ? %q", path, query)
	}
}
