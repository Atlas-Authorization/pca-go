package pca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"math/big"
	"strings"
	"testing"
)

func scKillNest(kind string, k int) any {
	var v any
	for i := 0; i < k; i++ {
		switch kind {
		case "array":
			v = []any{v}
		case "map":
			v = ScittCborMap{{Key: int64(0), Value: v}}
		default:
			v = ScittCborTag{Tag: 1, Value: v}
		}
	}
	return v
}

// The encoder accepts a value nested 512 deep and refuses 513, through arrays, maps and tags alike.
func TestScittEncodeDepthBoundary(t *testing.T) {
	for _, kind := range []string{"array", "map", "tag"} {
		if _, err := ScittCborEncode(scKillNest(kind, 512)); err != nil {
			t.Errorf("%s at 512: %v", kind, err)
		}
		if _, err := ScittCborEncode(scKillNest(kind, 513)); err == nil || err.Error() != "cbor: nesting too deep" {
			t.Errorf("%s at 513: %v", kind, err)
		}
	}
}

// The decoder has the same boundary; a map key is read one level below its map.
func TestScittDecodeDepthBoundary(t *testing.T) {
	for kind, unit := range map[string][]byte{"array": {0x81}, "map": {0xa1, 0x00}, "tag": {0xc1}} {
		if _, err := ScittCborDecode(append(bytes.Repeat(unit, 512), 0xf6)); err != nil {
			t.Errorf("%s at 512: %v", kind, err)
		}
		if _, err := ScittCborDecode(append(bytes.Repeat(unit, 513), 0xf6)); err == nil || err.Error() != "cbor: nesting too deep" {
			t.Errorf("%s at 513: %v", kind, err)
		}
	}
	keyAtLimit := append(bytes.Repeat([]byte{0x81}, 512), 0xa1, 0xf6, 0x00)
	if _, err := ScittCborDecode(keyAtLimit); err == nil || err.Error() != "cbor: nesting too deep" {
		t.Errorf("a key one level past the limit: %v", err)
	}
}

func TestScittEncodeRefusals(t *testing.T) {
	for _, n := range []int64{maxSafeInt + 1, -maxSafeInt - 1} {
		if _, err := ScittCborEncode(n); err == nil {
			t.Errorf("%d encoded", n)
		}
	}
	if _, err := ScittCborEncode(int64(maxSafeInt)); err != nil {
		t.Error(err)
	}
	if _, err := ScittCborEncode(ScittCborTag{Tag: 1, Value: 1.5}); err == nil {
		t.Error("a tag around an unsupported value encoded")
	}
	got, err := ScittCborEncode(ScittCborMap{{Key: "a", Value: int64(1)}, {Key: "a", Value: int64(2)}})
	if err != nil || !bytes.Equal(got, []byte{0xa1, 0x61, 'a', 0x02}) {
		t.Errorf("a repeated text key keeps the last value: %x %v", got, err)
	}
}

func TestScittReadHeadFaultsReturnZeros(t *testing.T) {
	for name, b := range map[string][]byte{"empty": nil, "indefinite": {0x5c}, "truncated": {0x38}, "non-minimal": {0x58, 0x01}} {
		major, arg, err := (&scReader{buf: b}).readHead()
		if err == nil || major != 0 || arg != 0 {
			t.Errorf("%s: %d %d %v", name, major, arg, err)
		}
	}
}

func scKillLeaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = ScittLeafHash([]byte{byte(i)})
	}
	return out
}

// The last leaf of a tree with an odd size has an even index: its path folds the right edge.
func TestScittInclusionRightEdge(t *testing.T) {
	for _, n := range []int{3, 5, 6, 7, 9} {
		leaves := scKillLeaves(n)
		root := ScittTreeHash(leaves)
		for i := 0; i < n; i++ {
			path, err := ScittInclusionPath(leaves, int64(i))
			if err != nil || !ScittVerifyInclusionPath(leaves[i], int64(i), int64(n), path, root) {
				t.Errorf("leaf %d of %d", i, n)
			}
		}
	}
}

func TestScittConsistencyRefusesEmptyFirstTree(t *testing.T) {
	root := make([]byte, 32)
	if ScittVerifyConsistencyPath(0, 0, root, root, nil) {
		t.Error("a proof from an empty tree verified")
	}
	if ScittVerifyConsistencyPath(0, 3, root, root, [][]byte{root}) {
		t.Error("first size 0 verified")
	}
	if !ScittVerifyConsistencyPath(2, 2, root, root, nil) {
		t.Error("equal trees")
	}
}

func TestScittEs256CanonicalBounds(t *testing.T) {
	mk := func(r, s *big.Int) []byte {
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	}
	one := big.NewInt(1)
	rMax := new(big.Int).Sub(scP256N, one)
	if !scIsCanonicalEs256(mk(one, one)) || !scIsCanonicalEs256(mk(rMax, scP256Half)) {
		t.Error("an in-range signature was refused")
	}
	if scIsCanonicalEs256(mk(scP256N, one)) {
		t.Error("r == n accepted")
	}
	if scIsCanonicalEs256(mk(one, new(big.Int).Add(scP256Half, one))) {
		t.Error("high s accepted")
	}
	if scIsCanonicalEs256(mk(big.NewInt(0), one)) || scIsCanonicalEs256(mk(one, big.NewInt(0))) {
		t.Error("a zero component accepted")
	}
	ok := mk(one, one)
	if scIsCanonicalEs256(ok[:63]) || scIsCanonicalEs256(append(append([]byte{}, ok...), 0)) {
		t.Error("a wrong length accepted")
	}
}

func TestScittSignFaults(t *testing.T) {
	payload := map[string]any{"a": "b"}
	var nilEc *ecdsa.PrivateKey
	_, edKey, _ := ed25519.GenerateKey(nil)
	for name, o := range map[string]ScittSignStatementOpts{
		"eddsa with a string key": {Alg: ScittAlgEdDSA, Key: "x", Issuer: "i"},
		"es256 with ed25519 key":  {Alg: ScittAlgES256, Key: edKey, Issuer: "i"},
		"es256 with nil key":      {Alg: ScittAlgES256, Key: nilEc, Issuer: "i"},
		"unsupported alg":         {Alg: "none", Key: edKey, Issuer: "i"},
		"unencodable issuer":      {Alg: ScittAlgEdDSA, Key: edKey, Issuer: "\xff"},
	} {
		if out, err := ScittSignStatement(payload, o); err == nil || out != nil {
			t.Errorf("%s: %x %v", name, out, err)
		}
	}
	if out, err := scSignBytes("none", nil, []byte("m")); err == nil || out != nil {
		t.Errorf("scSignBytes unsupported alg: %v %v", out, err)
	}
	if scVerifyBytes("none", edKey.Public(), []byte("m"), []byte("s"), false) {
		t.Error("an unsupported alg verified")
	}
}

func TestScittEs256VerifyKeyShapes(t *testing.T) {
	sig := make([]byte, 64)
	sig[31], sig[63] = 1, 1
	p256 := elliptic.P256()
	one := big.NewInt(1)
	for name, pub := range map[string]any{
		"string":     "key",
		"nil key":    (*ecdsa.PublicKey)(nil),
		"nil X":      &ecdsa.PublicKey{Curve: p256, Y: one},
		"nil Y":      &ecdsa.PublicKey{Curve: p256, X: one},
		"nil curve":  &ecdsa.PublicKey{X: one, Y: one},
		"other curve": &ecdsa.PublicKey{Curve: elliptic.P384(), X: one, Y: one},
	} {
		if scVerifyBytes(ScittAlgES256, pub, []byte("m"), sig, false) {
			t.Errorf("%s verified", name)
		}
	}
}

func TestScittAlgOfMissing(t *testing.T) {
	alg, err := scAlgOf(ScittCborMap{})
	if alg != "" || err == nil || err.Error() != "cose: missing alg header" {
		t.Errorf("%q %v", alg, err)
	}
	alg, err = scAlgOf(ScittCborMap{{Key: int64(ScittHdrAlg), Value: int64(-9)}})
	if alg != "" || err == nil || err.Error() != "cose: unsupported alg" {
		t.Errorf("%q %v", alg, err)
	}
}

func TestScittBuildReceiptFaults(t *testing.T) {
	root := B64u(make([]byte, 32))
	proof := ScittInclusionProof{Index: 0, Size: 1}
	_, edKey, _ := ed25519.GenerateKey(nil)
	bad := "\xff"
	for name, s := range map[string]ScittReceiptSigner{
		"unsupported alg":    {Alg: "none", Key: edKey},
		"unencodable issuer": {Alg: ScittAlgEdDSA, Key: edKey, Issuer: &bad},
		"wrong key type":     {Alg: ScittAlgEdDSA, Key: "key"},
	} {
		if out, err := ScittBuildReceipt(root, proof, s); err == nil || out != nil {
			t.Errorf("%s: %x %v", name, out, err)
		}
	}
}

func TestScittReceiptPayloadMustBeARoot(t *testing.T) {
	prot, err := ScittCborEncode(ScittCborMap{{Key: int64(ScittHdrAlg), Value: int64(-8)}, {Key: int64(ScittHdrVds), Value: int64(ScittVdsRfc9162Sha256)}})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := ScittEncodeInclusionProof(ScittInclusionProof{Index: 0, Size: 1})
	if err != nil {
		t.Fatal(err)
	}
	unprot := ScittCborMap{{Key: int64(ScittHdrVdsProofs), Value: ScittCborMap{{Key: int64(ScittProofTypeInclusion), Value: []any{pb}}}}}
	build := func(payload any) []byte {
		b, err := ScittCborEncode(ScittCborTag{Tag: ScittCoseSign1Tag, Value: []any{prot, unprot, payload, make([]byte, 64)}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, p := range map[string]any{"detached": nil, "a root": make([]byte, 32)} {
		if _, _, err := scDecodeReceipt(build(p)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, _, err = scDecodeReceipt(build(make([]byte, 31)))
	if err == nil || !strings.Contains(err.Error(), "must be 32 bytes") {
		t.Errorf("a 31-byte payload: %v", err)
	}
}
