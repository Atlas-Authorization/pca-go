package pca

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func p2xOcspEchoed(t *testing.T, exts ...[]byte) ([]byte, bool, error) {
	t.Helper()
	a1 := derTLV(0xa1, derTLV(0x30, exts...))
	n, err := readOcspNode(a1, 0, len(a1))
	if err != nil {
		t.Fatal(err)
	}
	return ocspEchoedNonce(a1, []ocspNode{{}, {}, {}, n}, 0)
}

func p2xOcspExt(oid string, value []byte) []byte {
	return derTLV(0x30, g02oid(oid), derTLV(0x04, value))
}

const p2xNonceOID = "1.3.6.1.5.5.7.48.1.2"

func TestP2xOcspEchoedNonceSkipsOtherExtensions(t *testing.T) {
	got, found, err := p2xOcspEchoed(t, p2xOcspExt("1.2.3.4", derTLV(0x04, []byte("zzzz"))), p2xOcspExt(p2xNonceOID, derTLV(0x04, []byte("abcd"))))
	if err != nil || !found || !bytes.Equal(got, []byte("abcd")) {
		t.Fatalf("%q %v %v", got, found, err)
	}
	if got, found, err := p2xOcspEchoed(t, p2xOcspExt("1.2.3.4", derTLV(0x04, []byte("zzzz")))); err != nil || found || got != nil {
		t.Fatalf("no nonce extension: %q %v %v", got, found, err)
	}
}

func TestP2xOcspEchoedNonceValueShapes(t *testing.T) {
	for _, c := range []struct {
		name string
		val  []byte
		want []byte
	}{
		{"one inner octet string", derTLV(0x04, []byte("abcd")), []byte("abcd")},
		{"bytes that are not DER", []byte("abcd"), []byte("abcd")},
		{"a single node of another type", derTLV(0x02, []byte{1}), derTLV(0x02, []byte{1})},
		{"an octet string followed by more bytes", append(derTLV(0x04, []byte("ab")), 'x'), append(derTLV(0x04, []byte("ab")), 'x')},
	} {
		got, found, err := p2xOcspEchoed(t, p2xOcspExt(p2xNonceOID, c.val))
		if err != nil || !found || !bytes.Equal(got, c.want) {
			t.Errorf("%s: %q %v %v", c.name, got, found, err)
		}
	}
}

func TestP2xOcspEchoedNonceMalformedExtension(t *testing.T) {
	for name, ext := range map[string][]byte{
		"one part":         derTLV(0x30, derTLV(0x04, []byte("a"))),
		"first not an OID": derTLV(0x30, derTLV(0x04, []byte("a")), derTLV(0x04, []byte("b"))),
	} {
		got, found, err := p2xOcspEchoed(t, ext)
		if found || got != nil || err == nil || err.Error() != "malformed extension" {
			t.Errorf("%s: %q %v %v", name, got, found, err)
		}
	}
}

func TestP2xOcspDelegatedResponderValidityHonoursSkew(t *testing.T) {
	f := g02newFx(t)
	resp := f.responder(t, func(c *x509.Certificate) { c.NotBefore = g02now.Add(30 * time.Second) }, f.inter, f.interK)
	respA := g02att(t, resp.Raw)
	der := f.mod(t, func(r *g02rsp) { r.rid, r.certs, r.signer = g02byName(respA), g02certs(resp.Raw), f.respK })
	if r := verifyNvidiaOcspResponseWith(der, f.leafA, f.interA, f.chain, f.nowMs, ocspOpts{skewMs: 60_000}); !r.ok || r.status != "good" {
		t.Fatalf("within the skew: %+v", r)
	}
	if r := verifyNvidiaOcspResponseWith(der, f.leafA, f.interA, f.chain, f.nowMs, ocspOpts{skewMs: 10_000}); r.ok || r.reason != "delegated responder certificate is outside its validity window" {
		t.Fatalf("beyond the skew: %+v", r)
	}
}

func TestP2xChainOcspOneByteExpectedNonceIsRequired(t *testing.T) {
	f := g02newFx(t)
	leafGood := f.base(t).der(t)
	res := checkChainOcsp(f.chain, [][]byte{leafGood}, f.nowMs, chainOcspOpts{expectedNonces: [][]byte{{0x01}}})
	if res.Reason == "" || !strings.HasSuffix(res.Reason, "rejected: response does not echo the nonce") {
		t.Fatalf("got %q", res.Reason)
	}
}
