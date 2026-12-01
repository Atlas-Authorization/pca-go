package pca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestP2xScittHeadFourByteArgument(t *testing.T) {
	got := scHead(0, 0x01020304)
	want := []byte{26, 1, 2, 3, 4}
	if string(got) != string(want) {
		t.Fatalf("%x", got)
	}
	got = scHead(1, 0xFFFFFFFF)
	if string(got) != string([]byte{0x3a, 0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("%x", got)
	}
}

func TestP2xScittDecodeMapKeyOrder(t *testing.T) {
	for name, b := range map[string][]byte{
		"duplicate": {0xa2, 0x01, 0x00, 0x01, 0x00},
		"unordered": {0xa2, 0x02, 0x00, 0x01, 0x00},
	} {
		v, err := ScittCborDecode(b)
		if err == nil || err.Error() != "cbor: map keys not canonically ordered / duplicate" || v != nil {
			t.Errorf("%s: %v %v", name, v, err)
		}
	}
	if _, err := ScittCborDecode([]byte{0xa2, 0x01, 0x00, 0x02, 0x00}); err != nil {
		t.Errorf("ordered keys: %v", err)
	}
}

func TestP2xScittReadHeadSimpleValue23(t *testing.T) {
	// info 23 is still a plain head; the unsupported range starts at info 24
	major, arg, err := (&scReader{buf: []byte{0xf7}}).readHead()
	if err != nil || major != 7 || arg != 23 {
		t.Fatalf("%d %d %v", major, arg, err)
	}
	major, arg, err = (&scReader{buf: []byte{0xf8, 0x20}}).readHead()
	if err == nil || err.Error() != "cbor: unsupported simple/float value" || major != 0 || arg != 0 {
		t.Fatalf("%d %d %v", major, arg, err)
	}
}

func TestP2xScittRootFromInclusionPathRefusals(t *testing.T) {
	leaf := make([]byte, 32)
	if r := ScittRootFromInclusionPath(leaf, -1, 1, nil); r != nil {
		t.Error("a negative index was accepted")
	}
	if r := ScittRootFromInclusionPath(leaf, 5, 1, nil); r != nil {
		t.Error("an index past the size was accepted")
	}
	if r := ScittRootFromInclusionPath(leaf, 0, 1, nil); r == nil {
		t.Error("a one-leaf tree must give its leaf")
	}
	// the size cap is inclusive: a tree of 2^53-1 leaves has a valid path for its last leaf
	size := int64(maxSafeInt)
	path := make([][]byte, 0, 64)
	found := false
	for l := 0; l <= 64; l++ {
		if ScittRootFromInclusionPath(leaf, size-1, size, path) != nil {
			found = true
			break
		}
		path = append(path, make([]byte, 32))
	}
	if !found {
		t.Error("the largest safe tree size must be accepted")
	}
}

func TestP2xScittConsistencyBounds(t *testing.T) {
	root := make([]byte, 32)
	if ScittVerifyConsistencyPath(0, 0, root, root, nil) {
		t.Error("an empty first tree verified")
	}
	if ScittVerifyConsistencyPath(maxSafeInt+1, maxSafeInt+1, root, root, nil) {
		t.Error("a size past the safe range verified")
	}
	if !ScittVerifyConsistencyPath(maxSafeInt, maxSafeInt, root, root, nil) {
		t.Error("the largest safe size must verify for equal roots")
	}
}

func TestP2xScittSignAndVerifyKeyGuards(t *testing.T) {
	if sig, err := scSignBytes(ScittAlgEdDSA, ed25519.PrivateKey(make([]byte, 10)), []byte("m")); err == nil || sig != nil {
		t.Errorf("a short ed25519 key signed: %v %v", sig, err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if scVerifyBytes(ScittAlgES256, &k.PublicKey, []byte("m"), make([]byte, 10), true) {
		t.Error("a short signature verified")
	}
}
