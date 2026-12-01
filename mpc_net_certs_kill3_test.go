package pca

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestM4xGenerateIdentityValidForTwoDays(t *testing.T) {
	_, certPEM, err := MpcGenerateIdentity("m4x", nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := mpcCertDER(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.NotAfter.Sub(c.NotBefore), 48*time.Hour+time.Minute; got != want {
		t.Fatalf("validity window %v, want %v", got, want)
	}
}
