package pca

import (
	"crypto/elliptic"
	"testing"
)

// The default chain limit is exactly 8 certificates.
func TestK3xSpiffeDefaultChainLimitIsEight(t *testing.T) {
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	chain := []string{l13Pem(leaf)}
	for i := 0; i < 7; i++ {
		chain = append(chain, l13Pem(ca.der))
	}
	_, err := VerifyX509Svid(chain, l13Opts(ca.der))
	if c, _ := l13CodeOf(err); c == "chain_too_long" {
		t.Fatalf("eight certificates are within the default limit: %v", err)
	}
	_, err = VerifyX509Svid(append(chain, l13Pem(ca.der)), l13Opts(ca.der))
	l13WantCode(t, "nine certificates", err, "chain_too_long", "certificate chain is too long")
}

func TestK3xSpiffeEmptyTrustBundleIsUntrustedRoot(t *testing.T) {
	ca := l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())
	leaf, _ := l13MakeLeaf(t, ca, elliptic.P256())
	_, err := VerifyX509Svid(l13Pem(leaf), l13Opts())
	l13WantCode(t, "no roots", err, "chain_untrusted_root", "trust bundle has no X.509 authorities")
}
