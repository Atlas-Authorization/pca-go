package pca

import (
	"errors"
	"testing"
)

func TestN3yEntropyJSSpaceBoundary(t *testing.T) {
	if !entropyIsJSSpace(0xa0) || entropyIsJSSpace(0xa1) || entropyIsJSSpace(0x9f) {
		t.Fatal("U+00A0 is whitespace and its neighbours are not")
	}
}

func TestN3yEntropyBuildURLRefusals(t *testing.T) {
	got, err := entropyBuildURL("not a url", "length", 4, nil)
	if err == nil || got != "" {
		t.Fatalf("an invalid URL: %q %v", got, err)
	}
	got, err = entropyBuildURL("ftp://h.example/p", "length", 4, nil)
	var ee *EntropyError
	if !errors.As(err, &ee) || ee.Code != "insecure_transport" || got != "" {
		t.Fatalf("a non-http scheme: %q %v", got, err)
	}
}

func TestN3yEntropyBuildURLShapes(t *testing.T) {
	// a trailing space (0x20) is trimmed with the other C0 characters, so it never reaches the last query value
	if got, err := entropyBuildURL("https://h.example/p?a=b ", "length", 4, nil); err != nil || got != "https://h.example/p?a=b&length=4" {
		t.Errorf("trailing space: %q %v", got, err)
	}
	// an empty userinfo writes no @
	if got, err := entropyBuildURL("https://@h.example/p", "length", 4, nil); err != nil || got != "https://h.example/p?length=4" {
		t.Errorf("empty userinfo: %q %v", got, err)
	}
}

func TestN3yEntropyBase64Decodes(t *testing.T) {
	got, err := ParseBase64("QUJD")
	if err != nil || string(got) != "ABC" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestN3yEntropyProportionWindowLimit(t *testing.T) {
	if _, err := ProportionCutoff(32, ProportionMaxWindow); err != nil {
		t.Fatalf("the largest window: %v", err)
	}
	if _, err := ProportionCutoff(32, ProportionMaxWindow+1); err == nil {
		t.Fatal("a window past the limit")
	}
}
