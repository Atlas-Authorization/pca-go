package pca

import (
	"errors"
	"fmt"
	"testing"
)

func TestP2xStrictParseBytesRefusesInvalidUTF8(t *testing.T) {
	_, err := StrictParseBytes([]byte{'"', 0xff, '"'})
	var se *StrictJsonError
	if !errors.As(err, &se) || err.Error() != "strict JSON: input is not valid UTF-8 (at offset 0)" {
		t.Fatalf("got %v", err)
	}
	v, err := StrictParseBytes([]byte(`"ok"`))
	if err != nil || v != "ok" {
		t.Fatalf("valid UTF-8 parses: %v %v", v, err)
	}
}

func TestP2xCanonicalJwsErrorText(t *testing.T) {
	if got := (&CanonicalJwsError{Reason: "bad-json", Detail: "x"}).Error(); got != "non-canonical compact JWS: bad-json (x)" {
		t.Fatalf("with detail: %q", got)
	}
	if got := (&CanonicalJwsError{Reason: "bom"}).Error(); got != "non-canonical compact JWS: bom" {
		t.Fatalf("without detail: %q", got)
	}
}

func TestP2xAsCanonicalJwsError(t *testing.T) {
	orig := &CanonicalJwsError{Reason: "bom", Detail: "d"}
	got, ok := AsCanonicalJwsError(fmt.Errorf("wrapped: %w", orig))
	if !ok || got != orig {
		t.Fatalf("a typed refusal is returned as is: %v %v", got, ok)
	}
	if got, ok := AsCanonicalJwsError(errors.New("other")); ok || got != nil {
		t.Fatalf("a foreign error is not a refusal: %v %v", got, ok)
	}
	if got, ok := AsCanonicalJwsError(nil); ok || got != nil {
		t.Fatalf("nil is not a refusal: %v %v", got, ok)
	}
	got, ok = AsCanonicalJwsError(errors.New("non-canonical compact JWS: bad-json (boom)"))
	if !ok || got == nil || got.Reason != "bad-json" || got.Detail != "boom" {
		t.Fatalf("a textual refusal is parsed: %v %v", got, ok)
	}
	got, ok = AsCanonicalJwsError(errors.New("non-canonical compact JWS: bom"))
	if !ok || got == nil || got.Reason != "bom" || got.Detail != "" {
		t.Fatalf("no detail: %v %v", got, ok)
	}
}

func TestP2xDecodeCanonicalJsonSegmentBadSegment(t *testing.T) {
	v, err := DecodeCanonicalJsonSegment("!!!")
	if err == nil || v != nil || err.Error() != "non-canonical compact JWS: bad-character" {
		t.Fatalf("got %v %v", v, err)
	}
	if v, err := DecodeCanonicalJsonSegment("e30"); err != nil || v == nil {
		t.Fatalf("a canonical segment decodes: %v %v", v, err)
	}
}

func TestP2xJwsSegmentsLengthBoundaryAndBadProtected(t *testing.T) {
	// "e30" (3) + "AAAA" (4) = 7 UTF-16 units.
	if _, err := AssertCanonicalJwsSegments("e30", "AAAA", 7); err != nil {
		t.Fatalf("exactly at the cap is accepted: %v", err)
	}
	_, err := AssertCanonicalJwsSegments("e30", "AAAA", 6)
	if err == nil || err.Error() != "non-canonical compact JWS: too-long" {
		t.Fatalf("one over the cap: %v", err)
	}
	h, err := AssertCanonicalJwsSegments("!!!", "AAAA", 0)
	if err == nil || h != nil || err.Error() != "non-canonical compact JWS: bad-character" {
		t.Fatalf("a bad protected segment: %v %v", h, err)
	}
}
