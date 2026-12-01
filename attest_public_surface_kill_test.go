package pca

import (
	"strings"
	"testing"
)

// A certificate without a readable public key is reported, not used.
func TestK5xVerifyCrlRefusesAnUnreadableIssuerKey(t *testing.T) {
	revoked, reason := VerifyCrl([]byte{0x30, 0x00}, &NodeCert{&attCert{}}, 0)
	if revoked != nil {
		t.Errorf("revoked set: %v", revoked)
	}
	const prefix = "CRL issuer key unreadable: "
	if !strings.HasPrefix(reason, prefix) || len(reason) == len(prefix) {
		t.Errorf("reason %q", reason)
	}
}

func TestK5xVerifySignedJsonRefusesAnUnreadableSignerKey(t *testing.T) {
	body, reason := VerifySignedJson("{}", "tcbInfo", &NodeCert{&attCert{}})
	if body != nil {
		t.Errorf("body: %v", body)
	}
	const prefix = "signer key unreadable: "
	if !strings.HasPrefix(reason, prefix) || len(reason) == len(prefix) {
		t.Errorf("reason %q", reason)
	}
}
