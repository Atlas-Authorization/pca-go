package pca

import (
	"bytes"
	"context"
	"testing"
)

// A source whose URL has no host is named "unknown", never with an empty host.
func TestK2xEntropySourceNameHost(t *testing.T) {
	for url, want := range map[string]string{
		"https://h.example/p": "http-qrng(h.example)",
		"not a url":           "http-qrng(unknown)",
		"foo:bar":             "http-qrng(unknown)",
	} {
		s, err := NewHttpQrngSource(HttpQrngConfig{URL: url})
		if err != nil || s.Name() != want {
			t.Errorf("%q: %v %v", url, s, err)
		}
	}
}

// An anu-uint8 reply without a readable JSON body is refused, not called.
func TestK2xEntropyAnuReplyWithoutJSON(t *testing.T) {
	s := l2cEntropySource(t, "anu-uint8", func(context.Context, string, map[string]string, string) (*QrngResponse, error) {
		return &QrngResponse{OK: true}, nil
	})
	if _, err := s.Fetch(2); err == nil || err.Error() != "QRNG: response body is not a JSON object" {
		t.Fatalf("got %v", err)
	}
}

func TestK2xEntropyJSSpaceSet(t *testing.T) {
	for _, r := range []rune{0x1680, 0x2000, 0x200a, 0x3000, 0x2028, 0xfeff} {
		if !entropyIsJSSpace(r) {
			t.Errorf("U+%04X is whitespace", r)
		}
	}
	for _, r := range []rune{0x167f, 0x1681, 0x1fff, 0x200b, 0x2fff, 0x3001} {
		if entropyIsJSSpace(r) {
			t.Errorf("U+%04X is not whitespace", r)
		}
	}
}

// DEL is percent-encoded, the character below it is not.
func TestK2xEntropyPercentEncodeDel(t *testing.T) {
	if got := entropyPercentEncode("\x7f~a", ""); got != "%7F~a" {
		t.Fatalf("got %q", got)
	}
}

// The mix's output length is committed in full width, so a length above 255 differs from its low byte.
func TestK2xEntropyMixLengthAbove255(t *testing.T) {
	local, quantum := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	got, err := MixEntropy(local, quantum, MixOptions{Length: 300})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, l2cMixExpect(t, local, quantum, 300)) {
		t.Fatal("a 300-byte mix differs from the specified construction")
	}
}
