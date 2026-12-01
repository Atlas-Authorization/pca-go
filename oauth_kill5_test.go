package pca

import "testing"

func TestK3xPrmURLRefusesABadResource(t *testing.T) {
	u, err := PrmURLForResource("http://a.com/x")
	if err == nil || u != "" || err.Error() != "prmPathForResource: resource identifier must use the https scheme" {
		t.Fatalf("%q %v", u, err)
	}
	if u, err = PrmURLForResource("https://a.com/x"); err != nil || u != "https://a.com/.well-known/oauth-protected-resource/x" {
		t.Fatalf("%q %v", u, err)
	}
}
