package pca

import (
	"bytes"
	"testing"
)

func TestLane8OcspRevocationReasonIsBigEndian(t *testing.T) {
	f := g02newFx(t)
	revAt := g02gts("20260101000000Z")
	for _, c := range []struct {
		enum []byte
		want int
	}{{[]byte{0x01}, 1}, {[]byte{0x01, 0x00}, 256}, {[]byte{0x01, 0x02, 0x03}, 0x010203}} {
		status := derTLV(0xa1, revAt, derTLV(0xa0, derTLV(0x0a, c.enum)))
		var det ocspDetail
		r := verifyNvidiaOcspResponseWith(f.withStatus(t, status), f.leafA, f.interA, f.chain, f.nowMs, ocspOpts{detail: &det})
		if !r.ok || r.status != "revoked" {
			t.Fatalf("%v: %+v", c.enum, r)
		}
		if !det.hasRevocationReason || det.revocationReason != c.want {
			t.Errorf("%v: reason %d (has %v), want %d", c.enum, det.revocationReason, det.hasRevocationReason, c.want)
		}
	}
}

func TestLane8ChainOcspRequireIdxMarksOnlyThoseIndices(t *testing.T) {
	f := g02newFx(t)
	leafGood := f.base(t).der(t)
	res := checkChainOcsp(f.chain, [][]byte{leafGood}, f.nowMs, chainOcspOpts{requireIdx: []float64{1}})
	want := "no GOOD OCSP response for required certificate '" + subjectLine(f.chain[1]) + "' (status: absent)"
	if res.Reason != want {
		t.Errorf("index 1 is required and has no response: %q, want %q", res.Reason, want)
	}
	if res := checkChainOcsp(f.chain, [][]byte{leafGood}, f.nowMs, chainOcspOpts{requireIdx: []float64{0}}); res.Reason != "" {
		t.Errorf("index 0 has a good response: %q", res.Reason)
	}
}

func TestLane8OcspEchoedNonceStructure(t *testing.T) {
	nonceOID := g02oid("1.3.6.1.5.5.7.48.1.2")
	other := g02oid("1.2.3.4")
	run := func(a1 []byte) ([]byte, bool, error) {
		n, err := readOcspNode(a1, 0, len(a1))
		if err != nil {
			t.Fatal(err)
		}
		return ocspEchoedNonce(a1, []ocspNode{{}, {}, {}, n}, 0)
	}
	ext := func(parts ...[]byte) []byte { return derTLV(0x30, parts...) }
	wrapped := func(exts ...[]byte) []byte { return derTLV(0xa1, derTLV(0x30, exts...)) }
	check := func(name string, a1 []byte, want []byte, wantFound bool, wantErr string) {
		t.Helper()
		got, found, err := run(a1)
		if wantErr != "" {
			if err == nil || err.Error() != wantErr {
				t.Errorf("%s: err %v, want %q", name, err, wantErr)
			}
			return
		}
		if err != nil || found != wantFound || !bytes.Equal(got, want) {
			t.Errorf("%s: %x %v %v, want %x %v", name, got, found, err, want, wantFound)
		}
	}
	nonce := []byte("abcd")
	check("inner octet string", wrapped(ext(nonceOID, derTLV(0x04, derTLV(0x04, nonce)))), nonce, true, "")
	intRaw := derTLV(0x02, []byte{5})
	check("exact non-octet node is the value itself", wrapped(ext(nonceOID, derTLV(0x04, intRaw))), intRaw, true, "")
	trail := append(derTLV(0x04, nonce), 0x00)
	check("octet string with trailing bytes is the value itself", wrapped(ext(nonceOID, derTLV(0x04, trail))), trail, true, "")
	check("other extension skipped", wrapped(ext(other, derTLV(0x04, nonce))), nil, false, "")
	check("one part", wrapped(ext(nonceOID)), nil, false, "malformed extension")
	check("first part not an OID", wrapped(ext(derTLV(0x02, []byte{1}), derTLV(0x04, nonce))), nil, false, "malformed extension")
	check("extension that does not parse", wrapped([]byte{0x30, 0x03, 0x04, 0x05, 0x00}), nil, false, "malformed extension")
	check("extensions that do not parse", derTLV(0xa1, derTLV(0x30, []byte{0x04, 0x05, 0x00})), nil, false, "malformed responseExtensions")
}
