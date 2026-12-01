package pca

import (
	"errors"
	"testing"
)

// Text that is neither a PCActn nor a strict base64url header is refused with the header's own reason.
func TestP3xOaToPCActnReportsTheHeaderError(t *testing.T) {
	_, err := oaToPCActn("%%%")
	_, want := gwDecodeHeader("%%%")
	if err == nil || want == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

func TestP3xOaOrFallsBackOnlyForNil(t *testing.T) {
	if oaOr(nil, "label") != "label" || oaOr("verb", "label") != "verb" {
		t.Fatal("oaOr takes the value unless it is nil")
	}
}

// With no verifier the signature-only path refuses, naming that.
func TestP3xOaAssertProofWithoutAVerifier(t *testing.T) {
	_, _, err := oaAssertProof(lane1OaProof("v"), nil, "", "lbl", nil)
	var d *OAToolDenied
	if !errors.As(err, &d) || d.Kind != "verify" || d.Message != "no verifier configured" {
		t.Fatalf("got %v", err)
	}
}

// A per-tool full-policy `authorize` keeps its own mode: the shared mode is not copied over an empty one.
func TestP3xOaMergeOptionsOwnAuthorizeKeepsItsMode(t *testing.T) {
	base := OAToolOptions{Mode: "signature-only"}
	over := &OAToolOptions{Authorize: &AuthorizeInput{}}
	if out := oaMergeOptions(base, over); out.Mode != "" || out.Authorize == nil {
		t.Fatalf("mode %q authorize %v", out.Mode, out.Authorize != nil)
	}
}

func TestP3xOaParseArgsPassesOtherValuesThrough(t *testing.T) {
	in := map[string]any{"a": 1.0}
	if got, ok := oaParseArgs(in).(map[string]any); !ok || got["a"] != 1.0 {
		t.Fatalf("got %v", oaParseArgs(in))
	}
}
