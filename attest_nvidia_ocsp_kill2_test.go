package pca

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"
)

func TestN5xOcspRevocationReasonWidthAndShape(t *testing.T) {
	f := g02newFx(t)
	revAt := g02gts("20260101000000Z")
	for _, c := range []struct {
		name string
		body []byte // the content of the [0] reason wrapper
		want int
		has  bool
	}{
		{"four bytes", derTLV(0x0a, []byte{1, 2, 3, 4}), 0x01020304, true},
		{"five bytes", derTLV(0x0a, []byte{1, 2, 3, 4, 5}), 0, false},
		{"empty wrapper", nil, 0, false},
		{"not an enumerated", derTLV(0x02, []byte{1}), 0, false},
	} {
		status := derTLV(0xa1, revAt, derTLV(0xa0, c.body))
		var det ocspDetail
		r := verifyNvidiaOcspResponseWith(f.withStatus(t, status), f.leafA, f.interA, f.chain, f.nowMs, ocspOpts{detail: &det})
		if !r.ok || r.status != "revoked" {
			t.Fatalf("%s: %+v", c.name, r)
		}
		if det.hasRevocationReason != c.has || det.revocationReason != c.want {
			t.Errorf("%s: reason %d (has %v), want %d (has %v)", c.name, det.revocationReason, det.hasRevocationReason, c.want, c.has)
		}
	}
}

func TestN5xOcspRevokedTimeSeconds(t *testing.T) {
	want := time.Date(2026, 1, 2, 3, 4, 59, 0, time.UTC).UnixMilli()
	if got := ocspRevokedMs("20260102030459Z"); got != want {
		t.Fatalf("got %d, want %d", got, want)
	}
}

func TestN5xChainOcspRequireIdxRefusesTheRoot(t *testing.T) {
	f := g02newFx(t)
	leafGood := f.base(t).der(t)
	res := checkChainOcsp(f.chain, [][]byte{leafGood}, f.nowMs, chainOcspOpts{requireIdx: []float64{2}})
	if res.Reason != "requireGood index 2 is not a non-root chain certificate" {
		t.Fatalf("got %q", res.Reason)
	}
	res = checkChainOcsp(f.chain, [][]byte{leafGood}, f.nowMs, chainOcspOpts{requireIdx: []float64{-1}})
	if res.Reason != "requireGood index -1 is not a non-root chain certificate" {
		t.Fatalf("got %q", res.Reason)
	}
}

func TestN5xOcspEchoedNonceMalformedWrappersAndOID(t *testing.T) {
	run := func(a1 []byte) ([]byte, bool, error) {
		n, err := readOcspNode(a1, 0, len(a1))
		if err != nil {
			t.Fatal(err)
		}
		return ocspEchoedNonce(a1, []ocspNode{{}, {}, {}, n}, 0)
	}
	seq := derTLV(0x30)
	for name, a1 := range map[string][]byte{
		"empty wrapper":  derTLV(0xa1),
		"two extensions": derTLV(0xa1, seq, seq),
	} {
		if _, found, err := run(a1); found || err == nil || err.Error() != "malformed responseExtensions" {
			t.Errorf("%s: found %v err %v", name, found, err)
		}
	}
	badOID := derTLV(0x30, derTLV(0x06), derTLV(0x04, []byte("abcd")))
	if _, found, err := run(derTLV(0xa1, derTLV(0x30, badOID))); found || err == nil {
		t.Errorf("an extension with an empty OID is an error: found %v err %v", found, err)
	}
}

// A response whose extensions cannot be read is refused as malformed when a nonce is required, not reported as a missing echo.
func TestN5xOcspNonceExtensionErrorIsReported(t *testing.T) {
	f := g02newFx(t)
	r := f.base(t)
	var parts [][]byte
	parts = append(parts, r.rid, r.produced, derTLV(0x30, r.singles...), derTLV(0xa1, derTLV(0x30, []byte{0x04, 0x05, 0x00})))
	tbs := derTLV(0x30, parts...)
	h := sha256.Sum256(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, r.signer, h[:])
	if err != nil {
		t.Fatal(err)
	}
	basic := derTLV(0x30, tbs, derTLV(0x30, g02oid("1.2.840.10045.4.3.2")), derTLV(0x03, append([]byte{0}, sig...)))
	res := verifyNvidiaOcspResponseWith(g02wrapBasic(basic), f.leafA, f.interA, f.chain, f.nowMs, ocspOpts{wantNonce: true, nonce: []byte("abcd")})
	if res.ok || res.reason != "OCSP response rejected: malformed responseExtensions" {
		t.Fatalf("got %+v", res)
	}
}
