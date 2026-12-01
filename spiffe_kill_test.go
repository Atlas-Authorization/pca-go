package pca

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// l7zDer encodes one DER element with a definite length.
func l7zDer(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	n := len(body)
	out := []byte{tag}
	switch {
	case n < 128:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

// l7zExt is one extension: OID, an optional critical flag (nil: absent), the value wrapped in an OCTET STRING.
func l7zExt(oid []byte, critical []byte, inner []byte) []byte {
	parts := [][]byte{l7zDer(0x06, oid)}
	if critical != nil {
		parts = append(parts, l7zDer(0x01, critical))
	}
	parts = append(parts, l7zDer(0x04, inner))
	return l7zDer(0x30, parts...)
}

// l7zCert wraps extensions into a certificate-shaped DER (only the parts the fact reader walks).
func l7zCert(exts ...[]byte) []byte {
	tbs := l7zDer(0x30, l7zDer(0x02, []byte{1}), l7zDer(0xa3, l7zDer(0x30, exts...)))
	return l7zDer(0x30, tbs)
}

var (
	l7zOidBC  = []byte{0x55, 0x1d, 0x13}
	l7zOidKU  = []byte{0x55, 0x1d, 0x0f}
	l7zOidSAN = []byte{0x55, 0x1d, 0x11}
)

func TestL7zSpiffeReadTLVErrors(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		want string
	}{
		{"empty", []byte{}, "der: truncated header"},
		{"one byte", []byte{0x30}, "der: truncated header"},
		{"high tag", []byte{0x1f, 0x00}, "der: high-tag-number form is not supported"},
		{"indefinite", []byte{0x30, 0x80}, "der: unsupported length form"},
		{"five length bytes", []byte{0x30, 0x85, 0, 0, 0, 0, 1}, "der: unsupported length form"},
		{"truncated length", []byte{0x30, 0x82, 0x01}, "der: truncated length"},
		{"content exceeds", []byte{0x30, 0x05, 0x00}, "der: content exceeds container"},
	}
	for _, c := range cases {
		if _, err := spiffeReadTLV(c.b, 0, len(c.b)); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// a four-byte length is the longest accepted
	b := []byte{0x30, 0x84, 0, 0, 0, 1, 0x00}
	tlv, err := spiffeReadTLV(b, 0, len(b))
	if err != nil || tlv.start != 6 || tlv.end != 7 {
		t.Errorf("four-byte length: %+v %v", tlv, err)
	}
	// an exact fit is fine and a short container is not
	b = []byte{0x04, 0x02, 0xaa, 0xbb}
	if tlv, err := spiffeReadTLV(b, 0, 4); err != nil || tlv.start != 2 || tlv.end != 4 {
		t.Errorf("exact fit: %+v %v", tlv, err)
	}
	if _, err := spiffeReadTLV(b, 0, 3); err == nil {
		t.Error("container one byte short accepted")
	}
	if _, err := spiffeReadTLV([]byte{0x04, 0x00}, 0, 2); err != nil {
		t.Errorf("a header that fills the container exactly: %v", err)
	}
}

func TestL7zSpiffeReadCertFactsErrors(t *testing.T) {
	cases := []struct {
		name string
		der  []byte
		want string
	}{
		{"not a sequence", []byte{0x31, 0x00}, "der: certificate is not a single SEQUENCE"},
		{"trailing bytes", []byte{0x30, 0x00, 0x00}, "der: certificate is not a single SEQUENCE"},
		{"bad child", []byte{0x30, 0x03, 0x30, 0x05, 0x00}, "der: content exceeds container"},
		{"no tbs", []byte{0x30, 0x00}, "der: missing tbsCertificate"},
		{"tbs not a sequence", []byte{0x30, 0x02, 0x04, 0x00}, "der: missing tbsCertificate"},
		{"bad tbs fields", []byte{0x30, 0x05, 0x30, 0x03, 0x04, 0x05, 0x00}, "der: content exceeds container"},
		{"bad extension wrapper", l7zDer(0x30, l7zDer(0x30, []byte{0xa3, 0x03, 0x30, 0x05, 0x00})), "der: content exceeds container"},
		{"empty extension wrapper", l7zDer(0x30, l7zDer(0x30, l7zDer(0xa3))), "der: malformed extensions"},
		{"wrapper holds no sequence", l7zDer(0x30, l7zDer(0x30, l7zDer(0xa3, l7zDer(0x02, []byte{0})))), "der: malformed extensions"},
		{"bad extension list", l7zDer(0x30, l7zDer(0x30, l7zDer(0xa3, l7zDer(0x30, []byte{0x30, 0x05, 0x00})))), "der: content exceeds container"},
		{"bad extension body", l7zCert([]byte{0x30, 0x03, 0x04, 0x05, 0x00}), "der: content exceeds container"},
		{"empty extension", l7zCert(l7zDer(0x30)), "der: malformed extension"},
		{"extension without oid", l7zCert(l7zDer(0x30, l7zDer(0x02, []byte{0}))), "der: malformed extension"},
		{"duplicate extension", l7zCert(l7zExt(l7zOidBC, nil, l7zDer(0x30)), l7zExt(l7zOidBC, nil, l7zDer(0x30))), "der: duplicate extension"},
		{"value not octets", l7zCert(l7zDer(0x30, l7zDer(0x06, l7zOidBC), l7zDer(0x02, []byte{0}))), "der: malformed extension value"},
		{"empty value", l7zCert(l7zExt(l7zOidBC, nil, nil)), "der: truncated header"},
		{"bad basic constraints", l7zCert(l7zExt(l7zOidBC, nil, l7zDer(0x30, []byte{0x02, 0x05, 0x00}))), "der: content exceeds container"},
		{"key usage not bits", l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x04, []byte{0, 0}))), "der: malformed keyUsage"},
		{"key usage too short", l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x03, []byte{0}))), "der: malformed keyUsage"},
		{"bad alt names", l7zCert(l7zExt(l7zOidSAN, nil, l7zDer(0x30, []byte{0x86, 0x05, 0x61}))), "der: content exceeds container"},
	}
	for _, c := range cases {
		f, err := spiffeReadCertFacts(c.der)
		if err == nil || err.Error() != c.want || f != nil {
			t.Errorf("%s: %v %v, want %q", c.name, f, err, c.want)
		}
	}
}

func TestL7zSpiffeReadCertFactsValues(t *testing.T) {
	// no extensions at all: the defaults
	f, err := spiffeReadCertFacts(l7zDer(0x30, l7zDer(0x30, l7zDer(0x02, []byte{1}))))
	if err != nil || f.pathLen != -1 || f.isCA || f.keyUsagePresent || len(f.uriSANs) != 0 {
		t.Fatalf("no extensions: %+v %v", f, err)
	}

	bcCA := l7zDer(0x30, l7zDer(0x01, []byte{0xff}), l7zDer(0x02, []byte{0x01, 0x00}))
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidBC, []byte{0xff}, bcCA)))
	if err != nil || !f.isCA || f.pathLen != 256 || f.badBoolean || len(f.unknownCritical) != 0 {
		t.Errorf("CA with path length 256: %+v %v", f, err)
	}
	bcNo := l7zDer(0x30, l7zDer(0x01, []byte{0x00}), l7zDer(0x02, []byte{0x03}))
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidBC, nil, bcNo)))
	if err != nil || f.isCA || f.pathLen != 3 {
		t.Errorf("not a CA, path length 3: %+v %v", f, err)
	}
	bcBad := l7zDer(0x30, l7zDer(0x01, []byte{0xff, 0xff}))
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidBC, nil, bcBad)))
	if err != nil || !f.badBoolean {
		t.Errorf("two-byte BOOLEAN inside basic constraints: %+v %v", f, err)
	}
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidBC, []byte{0xff, 0xff}, l7zDer(0x30))))
	if err != nil || !f.badBoolean {
		t.Errorf("two-byte critical BOOLEAN: %+v %v", f, err)
	}
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidBC, []byte{0xff}, l7zDer(0x30))))
	if err != nil || f.badBoolean {
		t.Errorf("one-byte critical BOOLEAN: %+v %v", f, err)
	}

	// critical flag handling
	unknown := []byte{0x2a, 0x03, 0x04}
	f, _ = spiffeReadCertFacts(l7zCert(l7zExt(unknown, []byte{0xff}, l7zDer(0x30))))
	if !reflect.DeepEqual(f.unknownCritical, []string{"2a0304"}) {
		t.Errorf("unknown critical: %v", f.unknownCritical)
	}
	f, _ = spiffeReadCertFacts(l7zCert(l7zExt(unknown, []byte{0x00}, l7zDer(0x30))))
	if len(f.unknownCritical) != 0 {
		t.Errorf("non-critical unknown: %v", f.unknownCritical)
	}
	f, _ = spiffeReadCertFacts(l7zCert(l7zExt(unknown, nil, l7zDer(0x30))))
	if len(f.unknownCritical) != 0 {
		t.Errorf("absent critical flag: %v", f.unknownCritical)
	}
	f, _ = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidKU, []byte{0xff}, l7zDer(0x03, []byte{0x07, 0x86}))))
	if len(f.unknownCritical) != 0 {
		t.Errorf("critical key usage is understood: %v", f.unknownCritical)
	}

	// key usage bits
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x03, []byte{0x01, 0x86}))))
	if err != nil || !f.keyUsagePresent || !f.digitalSignature || !f.keyCertSign || !f.crlSign {
		t.Errorf("key usage 0x86: %+v %v", f, err)
	}
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x03, []byte{0x07, 0x00}))))
	if err != nil || !f.keyUsagePresent || f.digitalSignature || f.keyCertSign || f.crlSign {
		t.Errorf("key usage 0x00: %+v %v", f, err)
	}
	f, _ = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x03, []byte{0x00, 0x04}))))
	if !f.keyCertSign || f.digitalSignature || f.crlSign {
		t.Errorf("key usage 0x04: %+v", f)
	}
	f, _ = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidKU, nil, l7zDer(0x03, []byte{0x00, 0x02}))))
	if !f.crlSign || f.digitalSignature || f.keyCertSign {
		t.Errorf("key usage 0x02: %+v", f)
	}

	// URI alternative names only
	san := l7zDer(0x30, l7zDer(0x82, []byte("dns.example")), l7zDer(0x86, []byte("spiffe://example.org/a")), l7zDer(0x86, []byte("spiffe://example.org/b")))
	f, err = spiffeReadCertFacts(l7zCert(l7zExt(l7zOidSAN, nil, san)))
	if err != nil || !reflect.DeepEqual(f.uriSANs, []string{"spiffe://example.org/a", "spiffe://example.org/b"}) {
		t.Errorf("uri SANs: %+v %v", f, err)
	}
}

func TestL7zParseSpiffeIDErrors(t *testing.T) {
	cases := []struct{ in, code string }{
		{"", "malformed_spiffe_id"},
		{"http://x/y", "malformed_spiffe_id"},
		{"spiffe:///path", "empty_trust_domain"},
		{"spiffe://" + strings.Repeat("a", 256), "trust_domain_too_long"},
		{"spiffe://Example.org/x", "invalid_trust_domain"},
		{"spiffe://example.org/x/", "invalid_path"},
		{"spiffe://example.org//x", "invalid_path"},
		{"spiffe://example.org/./x", "invalid_path"},
		{"spiffe://example.org/../x", "invalid_path"},
		{"spiffe://example.org/x y", "invalid_path"},
		{"spiffe://example.org/" + strings.Repeat("a", 2048), "id_too_long"},
	}
	for _, c := range cases {
		_, err := ParseSpiffeID(c.in)
		var ce *CodedError
		if err == nil || !errors.As(err, &ce) || ce.Code != c.code {
			t.Errorf("%q: %v, want %s", c.in, err, c.code)
		}
	}
	if _, err := ParseSpiffeID(""); err == nil || !strings.Contains(err.Error(), "SPIFFE ID must be a non-empty string") {
		t.Errorf("empty: %v", err)
	}
	if id, err := ParseSpiffeID("spiffe://" + strings.Repeat("a", 255) + "/ok"); err != nil || id.Path != "/ok" {
		t.Errorf("255-unit trust domain: %+v %v", id, err)
	}
	if id, err := ParseSpiffeID("spiffe://example.org"); err != nil || id.Path != "" || id.ID != "spiffe://example.org" {
		t.Errorf("no path: %+v %v", id, err)
	}
}

func TestL7zJoseSecs(t *testing.T) {
	good := map[string]float64{
		"1 second": 1, "5 secs": 5, "7 s": 7, "1 minute": 60, "2 mins": 120, "3 m": 180, "1 hour": 3600, "2 hrs": 7200,
		"1 day": 86400, "2 days": 172800, "1 week": 604800, "2 w": 1209600, "1 year": 31557600, "2 yrs": 63115200,
		"5 s ago": -5, "-3 s": -3, "+4 s": 4, "10 minutes from now": 600, "1.5 s": 2, "0.4 s": 0,
	}
	for in, want := range good {
		got, err := joseSecs(in)
		if err != nil || got != want {
			t.Errorf("joseSecs(%q) = %v %v, want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"garbage", "-1 s ago", "1 fortnight", ""} {
		if _, err := joseSecs(in); err == nil || err.Error() != "Invalid time period format" {
			t.Errorf("joseSecs(%q): %v", in, err)
		}
	}
	if got, err := joseSecs(nil); err != nil || got != 0 {
		t.Errorf("nil: %v %v", got, err)
	}
	if got, err := joseSecs(30.0); err != nil || got != 30 {
		t.Errorf("number: %v %v", got, err)
	}
	if _, err := joseSecs([]any{}); err == nil || err.Error() != "Invalid clockTolerance option type" {
		t.Errorf("list: %v", err)
	}
}
