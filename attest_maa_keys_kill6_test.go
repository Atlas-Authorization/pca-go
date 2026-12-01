package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func k16xRoot(t *testing.T, key *ecdsa.PrivateKey, serial int64, nb time.Time) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Root"},
		NotBefore: nb, NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLen: -1}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Two chained keys that share an anchor key but carry different notBefore: the merged record keeps the earlier one.
func TestK16xMaaSharedAnchorKeepsEarliestNotBefore(t *testing.T) {
	rootKey := l13Key(t, elliptic.P256())
	older := k16xRoot(t, rootKey, 2001, time.Now().Add(-48*time.Hour))
	newer := k16xRoot(t, rootKey, 2002, time.Now().Add(-24*time.Hour))
	leafKey := l13Key(t, elliptic.P256())
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2003), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	leaf, err := x509.CreateCertificate(rand.Reader, tpl, older, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	jw := &MaaJwks{Keys: []MaaJwk{
		{X5c: []string{l2fB64(leaf), l2fB64(older.Raw)}},
		{X5c: []string{l2fB64(leaf), l2fB64(newer.Raw)}},
	}}
	pol := MaaKeyPolicy{ChainRootSpkiSha256: []string{l2fSpkiHex(older)}}
	ev := EvaluateMaaJwks(jw, l2fIss, &pol, time.Now().UnixMilli())
	if len(ev.Rejected) != 0 || len(ev.Accepted) != 1 {
		t.Fatalf("both chains share one anchor: %+v", ev)
	}
	if got, want := ev.Accepted[0].NotBeforeMs, older.NotBefore.UnixMilli(); got != want {
		t.Errorf("notBefore %d, want the earlier %d", got, want)
	}
}
