package pca

import "testing"

func TestP7xFetchNvidiaRimRefusalsReturnAnEmptyString(t *testing.T) {
	for name, fetch := range map[string]NvidiaFetch{
		"no rim member":  nvPubKillStatusFetch(200, `{"other":1}`),
		"rim not string": nvPubKillStatusFetch(200, `{"rim":5}`),
		"not json":       nvPubKillStatusFetch(200, `not json`),
	} {
		if xml, err := FetchNvidiaRim("abc", NvidiaRimFetchOptions{Fetch: fetch}); err == nil || xml != "" || err.Error() != "RIM fetch: response has no rim field" {
			t.Errorf("%s: %q %v", name, xml, err)
		}
	}
	if xml, err := FetchNvidiaRim("a/b", NvidiaRimFetchOptions{Fetch: nvPubKillStatusFetch(200, `{"rim":"aGk="}`)}); err == nil || xml != "" || err.Error() != "fetchNvidiaRim: invalid RIM id" {
		t.Errorf("invalid id: %q %v", xml, err)
	}
}

func TestP7xOcspNonceMustBeNonEmpty(t *testing.T) {
	c := nvPubKillCert(t)
	if b, err := BuildNvidiaOcspRequest(c, c, NvidiaOcspRequestOptions{Nonce: []byte{}}); err == nil || b != nil || err.Error() != "nonce must be 1..32 bytes" {
		t.Errorf("empty nonce: %v %v", b, err)
	}
	if b, err := BuildNvidiaOcspRequest(c, c, NvidiaOcspRequestOptions{Nonce: make([]byte, 33)}); err == nil || b != nil {
		t.Errorf("33-byte nonce: %v %v", b, err)
	}
	if b, err := BuildNvidiaOcspRequest(c, c, NvidiaOcspRequestOptions{Nonce: []byte{1}}); err != nil || b == nil {
		t.Errorf("1-byte nonce: %v %v", b, err)
	}
}

func TestP7xOcspDERElemLongLengthForm(t *testing.T) {
	got := ocspDERElem(0x04, make([]byte, 256))
	if len(got) != 4+256 || got[0] != 0x04 || got[1] != 0x82 || got[2] != 0x01 || got[3] != 0x00 {
		t.Fatalf("% x", got[:4])
	}
	got = ocspDERElem(0x04, make([]byte, 128))
	if len(got) != 3+128 || got[1] != 0x81 || got[2] != 0x80 {
		t.Fatalf("% x", got[:3])
	}
}
