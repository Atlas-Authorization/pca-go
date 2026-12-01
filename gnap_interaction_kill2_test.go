package pca

import "testing"

func TestN4xInteractionHashRefusals(t *testing.T) {
	base := map[string]any{"clientNonce": "c", "asNonce": "a", "interactRef": "r", "grantEndpoint": "https://as.example/grant"}
	with := func(m any) map[string]any {
		a := map[string]any{}
		for k, v := range base {
			a[k] = v
		}
		a["hashMethod"] = m
		return a
	}
	if h, err := GnapInteractionHash(with("md5")); h != "" || err == nil || err.Error() != "hash_method md5 is not supported" {
		t.Fatalf("unsupported: %q %v", h, err)
	}
	// a name the reference's method table also finds is accepted by the membership test but is no hash algorithm
	if h, err := GnapInteractionHash(with("toString")); h != "" || err == nil || err.Error() != "hash_method toString is not a hash algorithm" {
		t.Fatalf("not an algorithm: %q %v", h, err)
	}
	if h, err := GnapInteractionHash(with("sha-256")); err != nil || h == "" {
		t.Fatalf("control: %q %v", h, err)
	}
}

// One decoded digit and one invalid digit stay as typed.
func TestN4xPercentDecodeMixedDigits(t *testing.T) {
	for _, s := range []string{"%fz", "%zf", "a%4g!", "%G1"} {
		if got := string(percentDecodeLenient(s)); got != s {
			t.Errorf("%q decoded to %q", s, got)
		}
	}
}

// Approving an interaction releases its user code from the index.
func TestN4xApproveReleasesTheUserCode(t *testing.T) {
	s := l7giServer()
	req := l7giReq()
	req["start"] = []any{"redirect", "user_code"}
	it, _, err := s.Start(req)
	if err != nil {
		t.Fatal(err)
	}
	if it.UserCode == "" || s.byCode[it.UserCode] != it.ID {
		t.Fatalf("the code is indexed while pending: %q", it.UserCode)
	}
	if _, err := s.Approve(it.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.byCode) != 0 {
		t.Fatalf("the code must be released: %v", s.byCode)
	}
}
