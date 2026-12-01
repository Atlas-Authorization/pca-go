package blstkit

import (
	"bytes"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

func abkSet(m map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for a, b := range m {
		out[a] = b
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func abkSetup(t *testing.T) (mpk, msk map[string]any) {
	t.Helper()
	mpk, msk, err := AbeSetup()
	if err != nil {
		t.Fatal(err)
	}
	return mpk, msk
}

var abkLeafA = map[string]any{"attr": "a"}

func TestAbeKillWireDecoding(t *testing.T) {
	if b, ok := abeUnb64u(5); ok || b != nil {
		t.Fatal("a non-string is not base64url")
	}
	if b, ok := abeUnb64u(""); !ok || len(b) != 0 {
		t.Fatal("the empty string decodes to no bytes")
	}
	if _, ok := abeUnb64u("!!!"); ok {
		t.Fatal("bad alphabet")
	}
	g1s, g2s := b64s(g1Bytes(abeG1)), b64s(g2Bytes(bbsBP2))
	inf1 := b64s(append([]byte{0xc0}, make([]byte, 47)...))
	inf2 := b64s(append([]byte{0xc0}, make([]byte, 95)...))
	short1 := b64s(append([]byte{0x80}, make([]byte, 46)...))
	short2 := b64s(append([]byte{0x80}, make([]byte, 94)...))
	if p, ok := abeG1FromB64(g1s); !ok || p == nil {
		t.Fatal("a valid G1 point")
	}
	if p, ok := abeG2FromB64(g2s); !ok || p == nil {
		t.Fatal("a valid G2 point")
	}
	for name, v := range map[string]any{"non-string": 5, "undecodable": "!!!", "empty": "", "short": short1, "infinity": inf1} {
		if p, ok := abeG1FromB64(v); ok || p != nil {
			t.Fatalf("G1 %s accepted", name)
		}
	}
	for name, v := range map[string]any{"non-string": 5, "undecodable": "!!!", "empty": "", "short": short2, "infinity": inf2} {
		if p, ok := abeG2FromB64(v); ok || p != nil {
			t.Fatalf("G2 %s accepted", name)
		}
	}
	good1, good2 := []any{g1s, g1s, g1s}, []any{g2s, g2s, g2s}
	if _, ok := readTri1(good1); !ok {
		t.Fatal("a valid G1 triple")
	}
	if _, ok := readTri2(good2); !ok {
		t.Fatal("a valid G2 triple")
	}
	for name, v := range map[string]any{"not a list": "x", "two": []any{g1s, g1s}, "four": []any{g1s, g1s, g1s, g1s}, "bad entry": []any{g1s, g1s, "!!!"}, "infinity": []any{g1s, g1s, inf1}} {
		if _, ok := readTri1(v); ok {
			t.Fatalf("G1 triple %s accepted", name)
		}
	}
	for name, v := range map[string]any{"not a list": "x", "two": []any{g2s, g2s}, "bad entry": []any{g2s, g2s, "!!!"}, "infinity": []any{g2s, g2s, inf2}} {
		if _, ok := readTri2(v); ok {
			t.Fatalf("G2 triple %s accepted", name)
		}
	}
	if out, ok := strTri([]any{"AA", "AQ", "Ag"}); !ok || out != [3]string{"AA", "AQ", "Ag"} {
		t.Fatalf("strTri: %v %v", out, ok)
	}
	for name, v := range map[string]any{"not a list": "x", "two": []any{"AA", "AA"}, "non-string": []any{"AA", 5, "AA"}, "undecodable": []any{"AA", "!!!", "AA"}} {
		if _, ok := strTri(v); ok {
			t.Fatalf("strTri %s accepted", name)
		}
	}
}

func TestAbeKillCanonicalScalar(t *testing.T) {
	enc := func(n *big.Int) string { return b64s(n.FillBytes(make([]byte, 32))) }
	rm1 := new(big.Int).Sub(BbsR, big.NewInt(1))
	rp1 := new(big.Int).Add(BbsR, big.NewInt(1))
	for name, c := range map[string]struct {
		in   any
		want bool
	}{
		"one": {enc(big.NewInt(1)), true}, "r-1": {enc(rm1), true},
		"zero": {enc(new(big.Int)), false}, "r": {enc(BbsR), false}, "r+1": {enc(rp1), false},
		"31 bytes": {b64s(make([]byte, 31)), false}, "33 bytes": {b64s(append([]byte{1}, make([]byte, 32)...)), false},
		"non-string": {5, false}, "undecodable": {"!!!", false},
	} {
		n, ok := canonicalScalar(c.in)
		if ok != c.want {
			t.Fatalf("%s: ok = %v", name, ok)
		}
		if !ok && name != "zero" && name != "r" && name != "r+1" && n != nil {
			t.Fatalf("%s: a scalar came back with a refusal", name)
		}
	}
}

func TestAbeKillSetupDrawsSevenScalarsInOrder(t *testing.T) {
	old := crand.Reader
	defer func() { crand.Reader = old }()
	var chunks [][]byte
	var s []*big.Int
	for i := 0; i < 8; i++ {
		c := bytes.Repeat([]byte{byte(i + 1)}, 48)
		chunks = append(chunks, c)
		s = append(s, fr(new(big.Int).SetBytes(c)))
	}
	q := &afQueue{chunks: chunks}
	crand.Reader = q
	mpk, msk, err := AbeSetup()
	if err != nil {
		t.Fatal(err)
	}
	if len(q.sizes) != 7 {
		t.Fatalf("AbeSetup drew %d scalars, want 7", len(q.sizes))
	}
	pk, sk, err := fameSetup([2]*big.Int{s[0], s[1]}, [2]*big.Int{s[2], s[3]}, [3]*big.Int{s[4], s[5], s[6]})
	if err != nil {
		t.Fatal(err)
	}
	wantMpk := map[string]any{"v": abeV2, "curve": "bls12-381",
		"h": []any{b64s(g2Bytes(pk.h1)), b64s(g2Bytes(pk.h2))}, "t": []any{b64s(pk.t1), b64s(pk.t2)}}
	wantMsk := map[string]any{"v": abeV2, "curve": "bls12-381",
		"a": []any{b64s(scalarBE(sk.a[0])), b64s(scalarBE(sk.a[1]))},
		"b": []any{b64s(scalarBE(sk.b[0])), b64s(scalarBE(sk.b[1]))},
		"g": tri1JSON(sk.g)}
	if !reflect.DeepEqual(mpk, wantMpk) || !reflect.DeepEqual(msk, wantMsk) {
		t.Fatal("the master keys are not built from the seven draws in order")
	}
}

func TestAbeKillParseMasterKeys(t *testing.T) {
	mpk, msk := abkSetup(t)
	if _, err := parseMsk(msk); err != nil {
		t.Fatal(err)
	}
	if _, err := parseMpk(mpk); err != nil {
		t.Fatal(err)
	}
	a, b := msk["a"].([]any), msk["b"].([]any)
	for name, m := range map[string]map[string]any{
		"a one":       abkSet(msk, "a", a[:1]),
		"a three":     abkSet(msk, "a", append(append([]any(nil), a...), a[0])),
		"a not a list": abkSet(msk, "a", "x"),
		"b one":       abkSet(msk, "b", b[:1]),
		"b three":     abkSet(msk, "b", append(append([]any(nil), b...), b[0])),
		"g bad":       abkSet(msk, "g", "x"),
		"g missing":   abkSet(msk, "g", nil),
		"v wrong":     abkSet(msk, "v", json.Number("3")),
	} {
		if got, err := parseMsk(m); got != nil || err != errInvalidMsk {
			t.Fatalf("msk %s: %v %v", name, got, err)
		}
	}
	if _, err := parseMsk("x"); err != errInvalidMsk {
		t.Fatal("a non-object master key")
	}
	h, tt := mpk["h"].([]any), mpk["t"].([]any)
	zeroGT := b64s(make([]byte, 576))
	for name, m := range map[string]map[string]any{
		"h one":        abkSet(mpk, "h", h[:1]),
		"h three":      abkSet(mpk, "h", append(append([]any(nil), h...), h[0])),
		"h not a list": abkSet(mpk, "h", "x"),
		"t one":        abkSet(mpk, "t", tt[:1]),
		"t three":      abkSet(mpk, "t", append(append([]any(nil), tt...), tt[0])),
		"t not a list": abkSet(mpk, "t", "x"),
		"h0 bad":       abkSet(mpk, "h", []any{"!!!", h[1]}),
		"h1 bad":       abkSet(mpk, "h", []any{h[0], "!!!"}),
		"t0 undecodable": abkSet(mpk, "t", []any{"!!!", tt[1]}),
		"t1 not in GT": abkSet(mpk, "t", []any{tt[0], zeroGT}),
	} {
		if got, err := parseMpk(m); got != nil || err != errInvalidMpk {
			t.Fatalf("mpk %s: %v %v", name, got, err)
		}
	}
	if _, err := parseMpk("x"); err != errInvalidMpk {
		t.Fatal("a non-object public key")
	}
}

func TestAbeKillIssueRefusals(t *testing.T) {
	_, msk := abkSetup(t)
	bad := abkSet(msk, "g", "x")
	k, err := AbeKeygenForAttributes(bad, []string{"a"})
	if k != nil {
		t.Fatal("a key came out of a bad master key")
	}
	bkErr(t, err, "invalid master secret key")
	k, err = AbeKeygenForCapability(bad, map[string]any{"holder": "h"}, nil, AbeCapabilityOpts{})
	if k != nil {
		t.Fatal("a capability key came out of a bad master key")
	}
	bkErr(t, err, "invalid master secret key")
	k, err = AbeKeygenForCapability(msk, map[string]any{"holder": "h"}, []string{"", "x"}, AbeCapabilityOpts{})
	if err != nil || k["holder"] != "h" {
		t.Fatalf("holder recorded: %v %v", k, err)
	}
	if pk := parseKey(abkSet(k, "attrs", "x")); pk != nil {
		t.Fatal("a key whose attrs is not an object must be refused")
	}
	if pk := parseKey(k); pk == nil || len(pk.attrs) != 2 {
		t.Fatalf("holder and extra attributes: %v", pk)
	}
}

func TestAbeKillEncryptRefusals(t *testing.T) {
	mpk, _ := abkSetup(t)
	ct, err := AbeEncryptForPolicy(mpk, "x", nil)
	if ct != nil {
		t.Fatal("ciphertext from a bad policy")
	}
	bkErr(t, err, "invalid policy: policy: not an object")
	var pe *PcaEncryptionError
	if !errors.As(err, &pe) {
		t.Fatal("a typed refusal")
	}
	ct, err = AbeEncryptForPolicy(abkSet(mpk, "h", "x"), abkLeafA, nil)
	if ct != nil {
		t.Fatal("ciphertext under a bad public key")
	}
	bkErr(t, err, "invalid master public key")
	ct, err = AbeEncryptForPolicy(mpk, abkLeafA, []byte("p"))
	if err != nil {
		t.Fatal(err)
	}
	salt, ok := abeUnb64u(ct["salt"])
	if !ok || len(salt) != 16 {
		t.Fatalf("the salt is %d bytes, want 16", len(salt))
	}
}

func TestAbeKillDecryptText(t *testing.T) {
	mpk, msk := abkSetup(t)
	ct, err := AbeEncryptForPolicy(mpk, abkLeafA, []byte("\xef\xbb\xbfhi\xff"))
	if err != nil {
		t.Fatal(err)
	}
	keyA, _ := AbeKeygenForAttributes(msk, []string{"a"})
	keyB, _ := AbeKeygenForAttributes(msk, []string{"b"})
	if s, ok := AbeDecryptText(keyA, ct); !ok || s != "hi�" {
		t.Fatalf("text = %q %v", s, ok)
	}
	if pt, ok := AbeDecrypt(keyA, ct); !ok || !bytes.Equal(pt, []byte("\xef\xbb\xbfhi\xff")) {
		t.Fatal("AbeDecrypt returns the raw bytes")
	}
	if s, ok := AbeDecryptText(keyB, ct); ok || s != "" {
		t.Fatalf("a key without the attribute: %q %v", s, ok)
	}
	if pt, ok := AbeDecrypt(keyB, ct); ok || pt != nil {
		t.Fatal("a key without the attribute must not decrypt")
	}
}

func TestAbeKillParseCiphertext(t *testing.T) {
	mpk, _ := abkSetup(t)
	ct, err := AbeEncryptForPolicy(mpk, abkLeafA, []byte("p"))
	if err != nil {
		t.Fatal(err)
	}
	if AbeParseCiphertext(ct) == nil {
		t.Fatal("a genuine ciphertext parses")
	}
	for name, c := range map[string]map[string]any{
		"salt not a string": abkSet(ct, "salt", 5),
		"iv undecodable":    abkSet(ct, "iv", "!!!"),
		"ct missing":        abkSet(ct, "ct", nil),
		"row undecodable":   abkSet(ct, "rows", []any{[]any{"!!!", "!!!", "!!!"}}),
		"row count":         abkSet(ct, "rows", []any{}),
		"ct0 bad":           abkSet(ct, "ct0", "x"),
	} {
		if AbeParseCiphertext(c) != nil {
			t.Fatalf("%s: parsed", name)
		}
	}
}

func TestAbeKillToolPayload(t *testing.T) {
	mpk, msk := abkSetup(t)
	keyA, _ := AbeKeygenForAttributes(msk, []string{"a"})
	keyB, _ := AbeKeygenForAttributes(msk, []string{"b"})
	ct, err := AbeEncryptToolPayload(mpk, abkLeafA, map[string]any{"x": "y"})
	if err != nil {
		t.Fatal(err)
	}
	payload, ok, reason := AbeDecryptWithCapability(keyA, ct)
	if !ok || reason != "" || !reflect.DeepEqual(payload, map[string]any{"x": "y"}) {
		t.Fatalf("payload %v %v %q", payload, ok, reason)
	}
	payload, ok, reason = AbeDecryptWithCapability(keyB, ct)
	if ok || payload != nil || reason != "capability does not satisfy the policy, or ciphertext is invalid" {
		t.Fatalf("wrong key: %v %v %q", payload, ok, reason)
	}
	raw, err := AbeEncryptForPolicy(mpk, abkLeafA, []byte("not json"))
	if err != nil {
		t.Fatal(err)
	}
	payload, ok, reason = AbeDecryptWithCapability(keyA, raw)
	if ok || payload != nil || reason != "decrypted payload is not valid JSON" {
		t.Fatalf("non-JSON payload: %v %v %q", payload, ok, reason)
	}
	if out, err := AbeEncryptToolPayload(mpk, abkLeafA, make(chan int)); err == nil || out != nil {
		t.Fatal("an unserialisable payload must be refused")
	}
}

func TestAbeKillSameIDAndVerbs(t *testing.T) {
	if !sameID(nil, nil) || sameID(nil, "x") || !sameID("a", "a") || sameID("a", "b") || sameID("a", nil) || sameID("a", 5) {
		t.Fatal("sameID")
	}
	if sameID(5, 5) || sameID(map[string]any{}, map[string]any{}) || sameID(true, true) {
		t.Fatal("only null and strings are ever identical")
	}
	if got := jsVerbs([]any{"a", 5, "b"}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("jsVerbs list = %v", got)
	}
	if got := jsVerbs("v"); !reflect.DeepEqual(got, []string{"v"}) {
		t.Fatalf("jsVerbs string = %v", got)
	}
	if jsVerbs(5) != nil {
		t.Fatal("jsVerbs of a number")
	}
}

func abkEnv(preds ...any) map[string]any {
	w := map[string]any{"alpha": 1.0, "beta": 1.0, "gamma": 1.0, "delta": 1.0, "epsilon": 1.0, "zeta": 1.0}
	risk := map[string]any{"weights": w, "theta1": 1.0, "theta2": 2.0, "kappa": 1.0, "lambda": 0.0, "rho": 0.0, "bMax": 1.0}
	return map[string]any{"type": "envelope", "goal_commit": "g", "predicates": preds, "caveats": []any{},
		"agent_binding": map[string]any{}, "risk_policy": risk}
}

func TestAbeKillCapabilityAttributes(t *testing.T) {
	scope := func(v any) any { return map[string]any{"type": "scope", "value": v} }
	capOf := func(caveats ...any) map[string]any { return map[string]any{"holder": "h", "caveats": caveats} }
	pred := func(verb, resource any) any {
		m := map[string]any{}
		if verb != nil {
			m["verb"] = verb
		}
		if resource != nil {
			m["resource"] = resource
		}
		return m
	}
	for name, c := range map[string]struct {
		cap  map[string]any
		want []string
	}{
		"scopes": {capOf(5, scope("x"), scope("x"), scope(5), map[string]any{"type": "other", "value": "v"},
			map[string]any{"type": "scopes", "values": []any{"p", "q", 5, "p"}},
			map[string]any{"type": "other2", "values": []any{"z"}}),
			[]string{"holder:h", "scope:p", "scope:q", "scope:x"}},
		"one predicate": {capOf(abkEnv(pred("read", "doc"))),
			[]string{`act:["read","doc"]`, "holder:h", "resource:doc", "verb:read"}},
		"two predicates": {capOf(abkEnv(pred("read", "doc"), []any{})),
			[]string{`act:["read","doc"]`, "holder:h"}},
		"verb only": {capOf(abkEnv(pred("read", nil))), []string{"holder:h", "verb:read"}},
		"no canonical pair": {capOf(abkEnv(pred("\xed\xa0\x80", "r"))), []string{"holder:h", "resource:r", "verb:\xed\xa0\x80"}},
		"verb list": {capOf(abkEnv(pred([]any{"a", "b", 5}, "r"))),
			[]string{`act:["a","r"]`, `act:["b","r"]`, "holder:h", "resource:r", "verb:a", "verb:b"}},
		"delegated hop": {map[string]any{"holder": "h", "parent": "p", "caveats": []any{scope("x")}}, []string{"holder:h"}},
	} {
		if got := AbeCapabilityAttributes(c.cap, AbeCapabilityOpts{}); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestAbeKillCapabilityChain(t *testing.T) {
	kp, err := pca.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	holder, err := pca.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	root, err := pca.MintRoot(kp, holder.Public, []any{map[string]any{"type": "scope", "value": "x"}}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := AbeCapabilityOpts{HaveChain: true, Chain: []any{root}}
	if got := AbeCapabilityAttributes(root, opts); !reflect.DeepEqual(got, []string{"holder:" + holder.Public, "scope:x"}) {
		t.Fatalf("a verified chain: %q", got)
	}
	other := abkSet(root, "id", "another")
	if got := AbeCapabilityAttributes(other, opts); len(got) != 0 {
		t.Fatalf("a capability that is not the chain's last hop: %q", got)
	}
	if got := AbeCapabilityAttributes(root, AbeCapabilityOpts{HaveChain: true}); len(got) != 0 {
		t.Fatalf("an empty chain: %q", got)
	}
	wrong := "not-the-principal"
	pinned := opts
	pinned.Principal = &wrong
	if got := AbeCapabilityAttributes(root, pinned); len(got) != 0 {
		t.Fatalf("a wrong pinned principal must yield no attributes: %q", got)
	}
	right := kp.Public
	pinned.Principal = &right
	if got := AbeCapabilityAttributes(root, pinned); len(got) != 2 {
		t.Fatalf("the right pinned principal: %q", got)
	}
}
