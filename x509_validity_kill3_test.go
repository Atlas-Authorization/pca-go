package pca

import "testing"

func TestP7xDerValidityMsNeedsBothBounds(t *testing.T) {
	badTo := g09dVCert(func(p *g09dVParts) {
		p.val = g09dTLV(0x30, g09dTLV(0x17, []byte("250101000000Z")), g09dTLV(0x17, []byte("3501010000xxZ")))
	})
	if _, _, ok := DerValidityMs(badTo); ok {
		t.Error("an unreadable notAfter must not be ok")
	}
	badFrom := g09dVCert(func(p *g09dVParts) {
		p.val = g09dTLV(0x30, g09dTLV(0x17, []byte("2501010000xxZ")), g09dTLV(0x17, []byte("350101000000Z")))
	})
	if _, _, ok := DerValidityMs(badFrom); ok {
		t.Error("an unreadable notBefore must not be ok")
	}
	if from, to, ok := DerValidityMs(g09dVCert(nil)); !ok || from >= to {
		t.Errorf("a good window: %d %d %v", from, to, ok)
	}
}

func TestP7xX509RawIsTheOnlySourceWhenPresent(t *testing.T) {
	from, to := int64(1000), int64(2000)
	c := X509ValidityLike{ValidFromDate: &from, ValidToDate: &to, Raw: []byte{1, 2, 3}}
	if _, _, fo, eo := X509ValidityMs(c); fo || eo {
		t.Errorf("unreadable DER must not fall back to the dates: %v %v", fo, eo)
	}
	if X509ValidAt(c, 1500, 0) {
		t.Error("an unreadable Raw fails closed")
	}
}

func TestP7xX509ValidAtExactBoundaries(t *testing.T) {
	from, to := int64(1000), int64(2000)
	c := X509ValidityLike{ValidFromDate: &from, ValidToDate: &to}
	for _, tc := range []struct {
		now  int64
		want bool
	}{{999, false}, {1000, true}, {2000, true}, {2001, false}} {
		if got := X509ValidAt(c, tc.now, 0); got != tc.want {
			t.Errorf("now %d: %v", tc.now, got)
		}
	}
}

func TestP7xParseOpenSslTimeRefusalIsZero(t *testing.T) {
	if ms, ok := ParseOpenSslTime("Feb 30 00:00:00 2020 GMT"); ok || ms != 0 {
		t.Errorf("%d %v", ms, ok)
	}
	if ms, ok := ParseOpenSslTime("Jan  1 24:00:00 2020 GMT"); ok || ms != 0 {
		t.Errorf("%d %v", ms, ok)
	}
}
