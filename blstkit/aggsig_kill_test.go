package blstkit

import (
	"bytes"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	blst "github.com/supranational/blst/bindings/go"
)

func akSK(n byte) []byte {
	b := make([]byte, 32)
	b[31] = n
	return b
}

func akPK(t *testing.T, sk []byte) []byte {
	t.Helper()
	pk, err := PublicKeyOf(sk)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func akPK64(t *testing.T, sk []byte) string { return b64u.EncodeToString(akPK(t, sk)) }

func akSign(t *testing.T, sk, msg []byte) []byte {
	t.Helper()
	s, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func akRegistry(t *testing.T, sks ...[]byte) *KeyRegistry {
	t.Helper()
	reg := NewKeyRegistry()
	for _, sk := range sks {
		pop, err := PopProve(sk)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Register(akPK(t, sk), pop); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

func akRegistered(t *testing.T, sk []byte) *RegisteredKey {
	t.Helper()
	pop, err := PopProve(sk)
	if err != nil {
		t.Fatal(err)
	}
	k, err := RegisterKey(akPK(t, sk), pop)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func akWithin(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: blocked (a lock was not released)", what)
	}
}

func akErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("want error %q, got %v", want, err)
	}
}

// akOffG1 is a compressed G1 point that is on the curve but outside the prime-order subgroup.
func akOffG1(t *testing.T) []byte {
	t.Helper()
	for x := 1; x < 250; x++ {
		b := make([]byte, 48)
		b[0], b[47] = 0x80, byte(x)
		if p := new(blst.P1Affine).Uncompress(b); p != nil && !p.InG1() {
			return b
		}
	}
	t.Skip("no off-subgroup G1 point found")
	return nil
}

func akOffG2(t *testing.T) []byte {
	t.Helper()
	for x := 1; x < 250; x++ {
		b := make([]byte, 96)
		b[0], b[95] = 0x80, byte(x)
		if p := new(blst.P2Affine).Uncompress(b); p != nil && !p.InG2() {
			return b
		}
	}
	t.Skip("no off-subgroup G2 point found")
	return nil
}

func akInfG1() []byte { return append([]byte{0xc0}, make([]byte, 47)...) }

func TestAggKillEncodingGuards(t *testing.T) {
	sk := akSK(7)
	pk := akPK(t, sk)
	sig := akSign(t, sk, []byte("m"))
	if !KeyValidate(pk) || !IsCanonicalSignature(sig) {
		t.Fatal("a real key and signature are canonical")
	}
	for _, b := range [][]byte{nil, {}, make([]byte, 48), make([]byte, 47), akInfG1()} {
		if KeyValidate(b) {
			t.Fatalf("KeyValidate(%x) must be false", b)
		}
	}
	for _, b := range [][]byte{nil, {}, make([]byte, 96), make([]byte, 95), sig[:95]} {
		if IsCanonicalSignature(b) {
			t.Fatalf("IsCanonicalSignature(%x) must be false", b)
		}
	}
	if Verify(akInfG1(), []byte("m"), append([]byte{0xc0}, make([]byte, 95)...)) {
		t.Fatal("the identity key never verifies")
	}
	if Verify(pk, []byte("m"), make([]byte, 96)) || Verify(nil, []byte("m"), sig) {
		t.Fatal("malformed inputs never verify")
	}
	if !Verify(pk, []byte("m"), sig) || Verify(pk, []byte("n"), sig) {
		t.Fatal("verify is bound to the message")
	}
}

func TestAggKillSecretKeys(t *testing.T) {
	const short, range_ = "invalid private key: expected 32 bytes", "invalid private key: expected 1 <= n < r"
	ff := bytes.Repeat([]byte{0xff}, 32)
	for _, c := range []struct {
		sk   []byte
		want string
	}{{make([]byte, 31), short}, {make([]byte, 33), short}, {nil, short}, {make([]byte, 32), range_}, {ff, range_}} {
		_, err := PublicKeyOf(c.sk)
		akErr(t, err, c.want)
		_, err = Sign(c.sk, []byte("m"))
		akErr(t, err, c.want)
		_, err = PopProve(c.sk)
		akErr(t, err, c.want)
		_, err = BlsPublicKey(c.sk)
		akErr(t, err, c.want)
	}
	s, err := BlsPublicKey(akSK(3))
	if err != nil || s != b64u.EncodeToString(akPK(t, akSK(3))) {
		t.Fatalf("BlsPublicKey = %q, %v", s, err)
	}
}

type akFixedReader struct{}

func (akFixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	if len(p) > 0 {
		p[len(p)-1] = 1
	}
	return len(p), nil
}

func TestAggKillKeyGen(t *testing.T) {
	topNonZero, b1High := false, false
	for i := 0; i < 300; i++ {
		sk, pk, err := KeyGen()
		if err != nil {
			t.Fatalf("draw %d: %v", i, err)
		}
		if len(sk) != 32 || len(pk) != 48 || !KeyValidate(pk) {
			t.Fatalf("draw %d: sk %d bytes, pk %d bytes", i, len(sk), len(pk))
		}
		if _, err := secretOf(sk); err != nil {
			t.Fatalf("draw %d: %v", i, err)
		}
		if got := akPK(t, sk); !bytes.Equal(got, pk) {
			t.Fatal("the returned public key belongs to the returned secret")
		}
		topNonZero = topNonZero || sk[0] != 0
		b1High = b1High || sk[1]&0x80 != 0
	}
	if !topNonZero || !b1High {
		t.Fatalf("the draw masks the top byte only: top byte seen non-zero %v, second byte high bit seen %v", topNonZero, b1High)
	}
}

func TestAggKillKeyGenRefusesDegenerateKey(t *testing.T) {
	old := crand.Reader
	crand.Reader = akFixedReader{}
	defer func() { crand.Reader = old }()
	sk, pk, err := KeyGen()
	if sk != nil || pk != nil {
		t.Fatalf("no key may come out of a degenerate draw: %x %x", sk, pk)
	}
	akErr(t, err, "keyGen: entropy source produced the degenerate key 1 (RNG failure); refusing to continue")
}

func TestAggKillAggregateAndKeyAggregation(t *testing.T) {
	sk1, sk2 := akSK(1), akSK(2)
	m := []byte("m")
	_, err := Aggregate(nil)
	akErr(t, err, "aggregate: need at least one signature")
	_, err = Aggregate([][]byte{make([]byte, 96)})
	akErr(t, err, "aggregate: every signature must be a 96-byte compressed G2 point")
	_, err = Aggregate([][]byte{akSign(t, sk1, m), nil})
	akErr(t, err, "aggregate: every signature must be a 96-byte compressed G2 point")
	_, err = Aggregate([][]byte{akSign(t, sk1, m), akOffG2(t)})
	akErr(t, err, "aggregate: a signature is not in the prime-order subgroup")

	_, err = AggregatePublicKeys(nil)
	akErr(t, err, "aggregatePublicKeys: need at least one key")
	for _, bad := range [][]byte{nil, make([]byte, 47), make([]byte, 48), append([]byte{0x9f}, bytes.Repeat([]byte{0xff}, 47)...)} {
		_, err = AggregatePublicKeys([][]byte{akPK(t, sk1), bad})
		akErr(t, err, "aggregatePublicKeys: bad key")
	}
	_, err = AggregatePublicKeys([][]byte{akPK(t, sk1), akOffG1(t)})
	akErr(t, err, "aggregatePublicKeys: a key is not in the prime-order subgroup")

	agg, err := AggregatePublicKeys([][]byte{akPK(t, sk1), akPK(t, sk2)})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Aggregate([][]byte{akSign(t, sk1, m), akSign(t, sk2, m)})
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(agg, m, sig) {
		t.Fatal("the aggregate signature verifies under the aggregate key")
	}
}

func TestAggKillRawAggregateVerifyGuards(t *testing.T) {
	sk1, sk2 := akSK(1), akSK(2)
	pk1, pk2 := akPK(t, sk1), akPK(t, sk2)
	m1, m2 := []byte("m1"), []byte("m2")
	agg, err := Aggregate([][]byte{akSign(t, sk1, m1), akSign(t, sk2, m2)})
	if err != nil {
		t.Fatal(err)
	}
	if !rawAggregateVerify([][]byte{pk1, pk2}, [][]byte{m1, m2}, agg) {
		t.Fatal("baseline")
	}
	if rawAggregateVerify([][]byte{pk1, pk2}, [][]byte{m1, m2}, make([]byte, 96)) {
		t.Fatal("a non-canonical aggregate")
	}
	if rawAggregateVerify(nil, nil, agg) {
		t.Fatal("no keys")
	}
	if rawAggregateVerify([][]byte{pk1, pk2}, [][]byte{m1}, agg) || rawAggregateVerify([][]byte{pk1}, [][]byte{m1, m2}, agg) {
		t.Fatal("keys and messages must pair up")
	}
	same, err := Aggregate([][]byte{akSign(t, sk1, m1), akSign(t, sk2, m1)})
	if err != nil {
		t.Fatal(err)
	}
	if !rawFastAggregateVerify([][]byte{pk1, pk2}, m1, same) {
		t.Fatal("the same-message aggregate verifies as a fast aggregate")
	}
	if rawAggregateVerify([][]byte{pk1, pk2}, [][]byte{m1, m1}, same) {
		t.Fatal("messages must be distinct")
	}
	// an identity key adds nothing to the pairing product, so only the key check keeps it out
	if rawAggregateVerify([][]byte{akInfG1(), pk2}, [][]byte{m1, m2}, akSign(t, sk2, m2)) {
		t.Fatal("an identity key is refused")
	}
}

func TestAggKillRawFastAggregateVerifyGuards(t *testing.T) {
	sk1 := akSK(1)
	pk1 := akPK(t, sk1)
	m := []byte("m")
	sig := akSign(t, sk1, m)
	if !rawFastAggregateVerify([][]byte{pk1}, m, sig) {
		t.Fatal("baseline")
	}
	if rawFastAggregateVerify(nil, m, sig) || rawFastAggregateVerify([][]byte{pk1}, m, make([]byte, 96)) {
		t.Fatal("no keys, or a non-canonical aggregate")
	}
	if rawFastAggregateVerify([][]byte{akInfG1(), pk1}, m, sig) {
		t.Fatal("an identity key is refused even though the sum of the keys is valid")
	}
}

func TestAggKillRegistry(t *testing.T) {
	sk := akSK(5)
	pk := akPK(t, sk)
	pop, err := PopProve(sk)
	if err != nil {
		t.Fatal(err)
	}
	_, err = RegisterKey(make([]byte, 48), pop)
	akErr(t, err, "public key fails KeyValidate (not a canonical, non-identity, prime-order G1 point)")
	_, err = RegisterKey(pk, pop[:95])
	akErr(t, err, "proof of possession is not a 96-byte compressed G2 signature")
	_, err = RegisterKey(pk, akSign(t, sk, pk))
	akErr(t, err, "proof of possession does not verify for this key")

	reg := NewKeyRegistry()
	k, err := reg.Register(pk, akSign(t, sk, pk))
	if k != nil || err == nil || reg.Size() != 0 || reg.Has(pk) {
		t.Fatalf("a bad proof admits nothing: %v %v %d", k, err, reg.Size())
	}
	k, err = reg.Register(pk, pop)
	if err != nil || k == nil || !bytes.Equal(k.Bytes(), pk) || reg.Size() != 1 || !reg.Has(pk) {
		t.Fatalf("register: %v %v", k, err)
	}
	if reg.Has(akPK(t, akSK(6))) || reg.Has(nil) || reg.Has(pk[:47]) || reg.Get(pk) != k {
		t.Fatal("only the admitted key is present")
	}
	var nilReg *KeyRegistry
	if nilReg.Get(pk) != nil || nilReg.Has(pk) {
		t.Fatal("a nil registry holds nothing")
	}

	// the read lock is released after every read
	akWithin(t, "Get then Register", func() {
		reg.Get(pk)
		reg.Register(pk, pop)
	})
	akWithin(t, "Size then Register", func() {
		reg.Size()
		reg.Register(pk, pop)
	})
}

func TestAggKillRegisteredKeyBytes(t *testing.T) {
	var nilKey *RegisteredKey
	if nilKey.Bytes() != nil || (&RegisteredKey{}).Bytes() != nil || (&RegisteredKey{b: akPK(t, akSK(1))}).Bytes() != nil {
		t.Fatal("an unregistered key has no bytes")
	}
	k := akRegistered(t, akSK(1))
	b := k.Bytes()
	if !bytes.Equal(b, akPK(t, akSK(1))) {
		t.Fatal("bytes of a registered key")
	}
	b[0] ^= 0xff
	if bytes.Equal(k.Bytes(), b) {
		t.Fatal("Bytes is a copy")
	}
}

func TestAggKillCheckRegistered(t *testing.T) {
	if got := checkRegistered(nil); got != "no keys" {
		t.Fatalf("got %q", got)
	}
	k := akRegistered(t, akSK(1))
	if got := checkRegistered([]*RegisteredKey{k}); got != "" {
		t.Fatalf("got %q", got)
	}
	want := "key 1 is not a registered key: it was not admitted through registerKey (proof of possession)"
	if got := checkRegistered([]*RegisteredKey{k, {}}); got != want {
		t.Fatalf("got %q", got)
	}
	m := []byte("m")
	sig := akSign(t, akSK(1), m)
	if AggregateVerify([]*RegisteredKey{nil}, [][]byte{m}, sig) || AggregateVerify(nil, nil, sig) {
		t.Fatal("unregistered keys never verify")
	}
	if !AggregateVerify([]*RegisteredKey{k}, [][]byte{m}, sig) || !FastAggregateVerify([]*RegisteredKey{k}, m, sig) {
		t.Fatal("a registered key verifies")
	}
	if FastAggregateVerify([]*RegisteredKey{k, k}, m, sig) {
		t.Fatal("a signer is not counted twice")
	}
}

// ---- capability chain ---------------------------------------------------------------------------------------------------

// akChain is a valid n-hop chain: hop i is issued by key i and binds key i+1; the registry holds the n issuers.
func akChain(t *testing.T, n int) (chain []any, agg []byte, reg *KeyRegistry, root string) {
	t.Helper()
	var sks [][]byte
	for i := 0; i <= n; i++ {
		sks = append(sks, akSK(byte(i+1)))
	}
	root = akPK64(t, sks[0])
	cap0, err := MintBlsRoot(sks[0], root, akPK64(t, sks[1]), []any{map[string]any{"type": "c0"}})
	if err != nil {
		t.Fatal(err)
	}
	chain = []any{cap0}
	prev := cap0
	for i := 1; i < n; i++ {
		c, err := BlsDelegate(prev, akPK64(t, sks[i+1]), []any{map[string]any{"type": fmt.Sprintf("c%d", i)}}, sks[i])
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
		prev = c
	}
	agg, err = AggregateChainSignatures(chain)
	if err != nil {
		t.Fatal(err)
	}
	return chain, agg, akRegistry(t, sks[:n]...), root
}

func akReason(t *testing.T, chain []any, agg []byte, reg *KeyRegistry, want string) {
	t.Helper()
	r := VerifyAggregatedChain(chain, agg, reg, nil)
	if r.Ok || r.Reason != want {
		t.Fatalf("want %q, got %+v", want, r)
	}
}

func TestAggKillChainDepthAndRegistry(t *testing.T) {
	chain, agg, reg, root := akChain(t, MaxChainDepth)
	if r := VerifyAggregatedChain(chain, agg, reg, &root); !r.Ok {
		t.Fatalf("a chain of exactly the maximum depth verifies: %+v", r)
	}
	long, lagg, lreg, _ := akChain(t, MaxChainDepth+1)
	akReason(t, long, lagg, lreg, "chain too long (max 16 hops)")
	akReason(t, chain, agg, nil, "a KeyRegistry of proof-of-possession-verified keys is required")
	akReason(t, nil, agg, reg, "empty chain")
	wrong := "someone-else"
	if r := VerifyAggregatedChain(chain, agg, reg, &wrong); r.Ok || r.Reason != "hop 0: root issuer is not the expected principal" {
		t.Fatalf("%+v", r)
	}
}

func TestAggKillChainMalformedHops(t *testing.T) {
	const bad = "hop 0: malformed capability"
	edits := map[string]func(c map[string]any){
		"no id":          func(c map[string]any) { delete(c, "id") },
		"no issuer":      func(c map[string]any) { delete(c, "issuer") },
		"no holder":      func(c map[string]any) { delete(c, "holder") },
		"no body_digest": func(c map[string]any) { delete(c, "body_digest") },
		"no sig":         func(c map[string]any) { delete(c, "sig") },
		"sig not string": func(c map[string]any) { c["sig"] = 5 },
		"other suite":    func(c map[string]any) { c["suite"] = "ed25519" },
		"parent number":  func(c map[string]any) { c["parent"] = 5 },
		"caveats string": func(c map[string]any) { c["caveats"] = "x" },
		"caveat number":  func(c map[string]any) { c["caveats"] = []any{5} },
		"caveat no type": func(c map[string]any) { c["caveats"] = []any{map[string]any{"x": "y"}} },
		"caveat type 5":  func(c map[string]any) { c["caveats"] = []any{map[string]any{"type": 5}} },
	}
	for name, edit := range edits {
		chain, agg, reg, _ := akChain(t, 2)
		edit(chain[0].(map[string]any))
		t.Run(name, func(t *testing.T) { akReason(t, chain, agg, reg, bad) })
	}
	chain, agg, reg, _ := akChain(t, 2)
	chain[1] = 5
	akReason(t, chain, agg, reg, "hop 1: malformed capability")
	chain, agg, reg, _ = akChain(t, 1)
	chain[0].(map[string]any)["parent"] = "AAAA"
	akReason(t, chain, agg, reg, "hop 0: root must not have a parent")
}

func TestAggKillChainBodyChecks(t *testing.T) {
	chain, agg, reg, _ := akChain(t, 2)
	chain[0].(map[string]any)["caveats"] = []any{map[string]any{"type": "zz"}}
	akReason(t, chain, agg, reg, "hop 0: body digest mismatch")
	chain, agg, reg, _ = akChain(t, 2)
	chain[0].(map[string]any)["id"] = "other"
	akReason(t, chain, agg, reg, "hop 0: body digest mismatch")

	// a body that cannot be canonicalized
	hop := map[string]any{"id": "x", "issuer": "\xed\xa0\x80", "holder": "h", "body_digest": "y", "sig": "z", "suite": BlsSuite, "caveats": []any{}}
	akReason(t, []any{hop}, agg, reg, "hop 0: malformed body")

	// an issuer that is not base64url, under a consistent digest
	sk := akSK(1)
	bad, err := MintBlsRoot(sk, "!!bad!!", akPK64(t, akSK(2)), []any{map[string]any{"type": "c0"}})
	if err != nil {
		t.Fatal(err)
	}
	akReason(t, []any{bad}, agg, reg, "hop 0: malformed issuer key")

	// a well-formed issuer that never proved possession
	chain, agg, _, _ = akChain(t, 2)
	akReason(t, chain, agg, akRegistry(t, akSK(1)), "hop 1: issuer key has no verified proof of possession (not in the registry)")
}

func TestAggKillChainLinks(t *testing.T) {
	chain, _, _, _ := akChain(t, 1)
	root := chain[0].(map[string]any)
	ph, err := CapHash(root)
	if err != nil {
		t.Fatal(err)
	}
	rootCav := root["caveats"].([]any)
	sk1, sk2 := akSK(2), akSK(3)
	h1, h2 := akPK64(t, sk1), akPK64(t, sk2)
	reg := akRegistry(t, akSK(1), sk1, sk2)
	try := func(want, issuer, holder string, caveats []any, parent any, signer []byte) {
		t.Helper()
		child, err := seal(issuer, holder, caveats, parent, signer)
		if err != nil {
			t.Fatal(err)
		}
		c := []any{root, child}
		agg, err := AggregateChainSignatures(c)
		if err != nil {
			t.Fatal(err)
		}
		akReason(t, c, agg, reg, want)
	}
	extra := append(append([]any{}, rootCav...), map[string]any{"type": "more"})
	try("hop 1: broken parent link", h1, h2, extra, "AAAA", sk1)
	try("hop 1: issuer is not the parent's bound holder", h2, h2, extra, ph, sk2)
	try("hop 1: drops parent caveat(s)", h1, h2, []any{}, ph, sk1)
	try("hop 1: caveat 0 altered or reordered", h1, h2, []any{map[string]any{"type": "zz"}}, ph, sk1)

	// the honest child verifies, and a wrong aggregate does not
	child, err := seal(h1, h2, extra, ph, sk1)
	if err != nil {
		t.Fatal(err)
	}
	c := []any{root, child}
	agg, err := AggregateChainSignatures(c)
	if err != nil {
		t.Fatal(err)
	}
	if r := VerifyAggregatedChain(c, agg, reg, nil); !r.Ok {
		t.Fatalf("%+v", r)
	}
	one, err := AggregateChainSignatures(c[:1])
	if err != nil {
		t.Fatal(err)
	}
	akReason(t, c, one, reg, "hop sig fields do not sum to the aggregate signature")
	bad := []any{root, child}
	child2 := map[string]any{}
	for k, v := range child {
		child2[k] = v
	}
	child2["sig"] = "!!!"
	bad[1] = child2
	akReason(t, bad, agg, reg, "malformed hop sig")
}

func TestAggKillChainSignatureErrors(t *testing.T) {
	_, err := AggregateChainSignatures(nil)
	akErr(t, err, "aggregateChainSignatures: empty chain")
	for _, c := range [][]any{{5}, {map[string]any{}}, {map[string]any{"sig": 5}}, {map[string]any{"sig": "!!!"}}} {
		_, err = AggregateChainSignatures(c)
		akErr(t, err, "aggregateChainSignatures: hop sig is not valid base64url")
		_, err = AggregateWitnessCosignatures(c)
		akErr(t, err, "aggregateWitnessCosignatures: cosignature sig is not valid base64url")
	}
	_, err = AggregateWitnessCosignatures(nil)
	akErr(t, err, "aggregateWitnessCosignatures: empty set")
}

func TestAggKillCapabilityBuildErrors(t *testing.T) {
	sk := akSK(1)
	pub := akPK64(t, sk)
	surrogate := "\xed\xa0\x80"
	_, err := MintBlsRoot(sk, pub, "h", []any{map[string]any{"type": surrogate}})
	if err == nil {
		t.Fatal("caveats that cannot be canonicalized are refused")
	}
	root, err := MintBlsRoot(sk, pub, pub, []any{map[string]any{"type": "c0"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BlsDelegate(root, "h", []any{map[string]any{"type": surrogate}}, sk); err == nil {
		t.Fatal("added caveats that cannot be canonicalized are refused")
	}
	noHolder := map[string]any{"caveats": []any{}}
	_, err = BlsDelegate(noHolder, "h", []any{}, sk)
	akErr(t, err, "parent has no holder")
	_, err = BlsAttenuate(noHolder, []any{}, sk)
	akErr(t, err, "parent has no holder")
	_, err = BlsDelegate(map[string]any{"holder": "h", "caveats": "x"}, "h", []any{}, sk)
	akErr(t, err, "caveats must be an array")
	if _, err := BlsDelegate(map[string]any{"holder": "h", "caveats": []any{map[string]any{"type": surrogate}}}, "h", []any{}, sk); err == nil {
		t.Fatal("parent caveats that cannot be canonicalized are refused")
	}
	if _, err := BlsDelegate(map[string]any{"holder": "h", "caveats": []any{}, "x": surrogate}, "h", []any{}, sk); err == nil {
		t.Fatal("a parent that cannot be hashed is refused")
	}
	if _, err := BlsDelegate(root, "h", []any{}, make([]byte, 32)); err == nil {
		t.Fatal("a bad signing key is refused")
	}
}

// ---- witness cosignatures -----------------------------------------------------------------------------------------------

func akStatement(root string) map[string]any {
	return map[string]any{"size": json.Number("5"), "root": root, "prev_root": "p", "guardian_epoch": json.Number("1")}
}

func TestAggKillWitnessCosignatures(t *testing.T) {
	st := akStatement("r")
	sk1, sk2 := akSK(1), akSK(2)
	c1, err := CosignTreeHead(st, sk1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := CosignTreeHead(st, sk2)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyWitnessCosignature(st, c1) || VerifyWitnessCosignature(akStatement("r2"), c1) {
		t.Fatal("a cosignature is bound to its statement")
	}
	if VerifyWitnessCosignature(st, nil) || VerifyWitnessCosignature(akStatement("\xed\xa0\x80"), c1) {
		t.Fatal("no cosignature, or an unhashable statement, never verifies")
	}
	agg, err := AggregateWitnessCosignatures([]any{c1, c2})
	if err != nil {
		t.Fatal(err)
	}
	keys := []*RegisteredKey{akRegistered(t, sk1), akRegistered(t, sk2)}
	if !VerifyAggregatedWitnessCosignatures(st, keys, agg) || VerifyAggregatedWitnessCosignatures(akStatement("r2"), keys, agg) {
		t.Fatal("the aggregate is bound to the statement")
	}
	if VerifyAggregatedWitnessCosignatures(akStatement("\xed\xa0\x80"), keys, agg) {
		t.Fatal("an unhashable statement never verifies")
	}
}

func TestAggKillCosignErrors(t *testing.T) {
	if _, err := CosignTreeHead(akStatement("\xed\xa0\x80"), akSK(1)); err == nil {
		t.Fatal("an unhashable statement is refused")
	}
	_, err := CosignTreeHead(akStatement("r"), make([]byte, 32))
	akErr(t, err, "invalid private key: expected 1 <= n < r")
	if _, err := witnessMessage(akStatement("\xed\xa0\x80")); err == nil {
		t.Fatal("witnessMessage refuses an unhashable statement")
	}
}
