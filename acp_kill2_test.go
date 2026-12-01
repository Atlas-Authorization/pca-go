package pca

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

type acpKillStore struct {
	seen map[string]bool
	fail bool
}

func (s *acpKillStore) Claim(jti string, _ float64) (bool, error) {
	if s.fail {
		return false, errors.New("down")
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	if s.seen[jti] {
		return false, nil
	}
	s.seen[jti] = true
	return true, nil
}

func acpKillKeys() (signKey, verifyKey map[string]any, pub ed25519.PublicKey) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	pub, _ = ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	e := base64.RawURLEncoding
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "d": e.EncodeToString(seed)},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "x": e.EncodeToString(pub)}, pub
}

func acpKillProof() map[string]any {
	usd := "USD"
	return map[string]any{
		"cap_chain": []any{map[string]any{"holder": "alice", "caveats": []any{AcpSpendCapCaveat(1000, &usd)}}},
		"exp":       json.Number("4102444800000"), "aud": "aud1", "grant_ref": "gr",
		"action": map[string]any{"verb": "pay", "resource": "res", "params_digest": "pd"},
	}
}

func acpKillMintOpts() map[string]any {
	sk, _, _ := acpKillKeys()
	return map[string]any{"amount": json.Number("500"), "currency": "USD", "merchant": "shop", "session": "s1",
		"expiresAt": json.Number("4102444000000"), "signingKey": sk, "now": json.Number("1700000000000"),
		"paymentMethod": map[string]any{"type": "card"}, "jti": "j1"}
}

func acpKillSeg(t *testing.T, tok string, i int) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[i])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAcpKillMint(t *testing.T) {
	tok, err := AcpMintDelegatedPaymentToken(acpKillProof(), acpKillMintOpts())
	if err != nil {
		t.Fatal(err)
	}
	if h := acpKillSeg(t, tok, 0); h != `{"alg":"EdDSA","typ":"acp-delegated-payment"}` {
		t.Fatalf("header %s", h)
	}
	p := acpKillSeg(t, tok, 1)
	if !strings.HasPrefix(p, `{"typ":"acp-delegated-payment","ver":1,"jti":"j1","session":"s1","merchant":"shop","amount":500,"currency":"USD","iat":1700000000000,"exp":4102444000000,"paymentMethod":{"type":"card"},"humanPresent":false,"pca":{"digest":"`) {
		t.Fatalf("claims %s", p)
	}
	if !strings.HasSuffix(p, `"aud":"aud1","grant_ref":"gr","leaf_holder":"alice","verb":"pay","resource":"res","params_digest":"pd"}}`) {
		t.Fatalf("claims %s", p)
	}
	o := acpKillMintOpts()
	o["kid"], o["issuer"], o["category"], o["humanPresent"] = "k1", "me", "food", true
	delete(o, "jti")
	tok, err = AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if err != nil {
		t.Fatal(err)
	}
	if h := acpKillSeg(t, tok, 0); h != `{"alg":"EdDSA","typ":"acp-delegated-payment","kid":"k1"}` {
		t.Fatalf("header %s", h)
	}
	p = acpKillSeg(t, tok, 1)
	if !strings.Contains(p, `"humanPresent":true,"category":"food","iss":"me","pca":{`) {
		t.Fatalf("claims %s", p)
	}
	c := acpParseClaims([]byte(p))
	if c == nil || len(c["jti"].(string)) != 43 {
		t.Fatalf("derived jti: %v", c)
	}
	// the derived jti is deterministic for the same request and differs with the session
	tok2, _ := AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if acpParseClaims([]byte(acpKillSeg(t, tok2, 1)))["jti"] != c["jti"] {
		t.Fatal("jti must be deterministic")
	}
	o["session"] = "s2"
	tok3, _ := AcpMintDelegatedPaymentToken(acpKillProof(), o)
	if acpParseClaims([]byte(acpKillSeg(t, tok3, 1)))["jti"] == c["jti"] {
		t.Fatal("jti must bind the session")
	}
	// a non-finite now falls back to the wall clock (a far-future expiry still passes)
	o = acpKillMintOpts()
	o["now"] = math.Inf(1)
	if _, err := AcpMintDelegatedPaymentToken(acpKillProof(), o); err != nil {
		t.Fatalf("infinite now: %v", err)
	}
	o["now"] = "abc"
	if _, err := AcpMintDelegatedPaymentToken(acpKillProof(), o); err != nil {
		t.Fatalf("string now: %v", err)
	}
}

func TestAcpKillMintRefusals(t *testing.T) {
	type tc struct {
		name  string
		proof func() map[string]any
		mod   func(o map[string]any)
		want  string
	}
	same := func() map[string]any { return acpKillProof() }
	cases := []tc{
		{"over cap", same, func(o map[string]any) { o["amount"] = json.Number("5000") }, "refused: amount 5000 exceeds the authorized spend cap 1000"},
		{"currency", same, func(o map[string]any) { o["currency"] = "EUR" }, `refused: currency "EUR" is not the authorized currency "USD"`},
		{"past", same, func(o map[string]any) { o["expiresAt"] = json.Number("1600000000000") }, "refused: expiresAt is not in the future"},
		{"equal to now", same, func(o map[string]any) { o["expiresAt"] = json.Number("1700000000000") }, "refused: expiresAt is not in the future"},
		{"not finite", same, func(o map[string]any) { o["expiresAt"] = "x" }, "refused: expiresAt must be a finite epoch-ms timestamp"},
		{"missing expiry", same, func(o map[string]any) { delete(o, "expiresAt") }, "refused: expiresAt must be a finite epoch-ms timestamp"},
		{"outlives", same, func(o map[string]any) { o["expiresAt"] = json.Number("4102444900000") }, "refused: token expiry 4102444900000 would outlive the proof's exp 4102444800000"},
		{"no proof exp", func() map[string]any { p := acpKillProof(); delete(p, "exp"); return p }, func(o map[string]any) {}, "would outlive the proof's exp undefined"},
		{"no session", same, func(o map[string]any) { delete(o, "session") }, "refused: a session id is required"},
		{"empty session", same, func(o map[string]any) { o["session"] = "" }, "refused: a session id is required"},
		{"no chain", func() map[string]any { p := acpKillProof(); delete(p, "cap_chain"); return p }, func(o map[string]any) {}, "PCActn carries no capability chain (fail closed)"},
		{"empty chain", func() map[string]any { p := acpKillProof(); p["cap_chain"] = []any{}; return p }, func(o map[string]any) {}, "PCActn carries no capability chain (fail closed)"},
		{"bad alg", same, func(o map[string]any) { o["alg"] = "ES256" }, "Invalid key for this operation"},
	}
	for _, c := range cases {
		o := acpKillMintOpts()
		c.mod(o)
		_, err := AcpMintDelegatedPaymentToken(c.proof(), o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v want %q", c.name, err, c.want)
		}
		if _, isAuth := err.(*AcpAuthorityError); isAuth == (c.name == "bad alg") {
			t.Fatalf("%s: error type %T", c.name, err)
		}
	}
	if _, err := AcpMintDelegatedPaymentToken(acpKillProof(), nil); err == nil || !strings.Contains(err.Error(), "reading 'now'") {
		t.Fatalf("nil opts: %v", err)
	}
	if _, err := AcpMintDelegatedPaymentToken(acpKillProof(), acpKillMintOpts()); err != nil {
		t.Fatal(err)
	}
	p := acpKillProof()
	delete(p, "action")
	if _, err := AcpMintDelegatedPaymentToken(p, acpKillMintOpts()); err == nil || !strings.Contains(err.Error(), "reading 'verb'") {
		t.Fatalf("no action: %v", err)
	}
}

func acpKillVerifyOpts(store AcpSingleUseStore) map[string]any {
	_, vk, _ := acpKillKeys()
	return map[string]any{"expectedMerchant": "shop", "amount": json.Number("500"), "verifyKey": vk, "now": json.Number("1700000000000"),
		"expectedCurrency": "USD", "singleUse": store}
}

func TestAcpKillVerify(t *testing.T) {
	tok, err := AcpMintDelegatedPaymentToken(acpKillProof(), acpKillMintOpts())
	if err != nil {
		t.Fatal(err)
	}
	store := &acpKillStore{}
	r, err := AcpVerifyDelegatedPaymentToken(tok, acpKillVerifyOpts(store))
	if err != nil || r["ok"] != true {
		t.Fatalf("%v %v", r, err)
	}
	cl := r["claims"].(map[string]any)
	if cl["jti"] != "j1" || cl["amount"] != json.Number("500") {
		t.Fatalf("claims %v", cl)
	}
	if r, _ = AcpVerifyDelegatedPaymentToken(tok, acpKillVerifyOpts(store)); r["ok"] != false || r["reason"] != "the delegated payment token was already redeemed" {
		t.Fatalf("replay: %v", r)
	}
	fresh := func() map[string]any { return acpKillVerifyOpts(&acpKillStore{}) }
	reason := func(name string, o map[string]any, token any, want string) {
		t.Helper()
		r, err := AcpVerifyDelegatedPaymentToken(token, o)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, _ := r["reason"].(string)
		if r["ok"] != false || !strings.Contains(got, want) {
			t.Fatalf("%s: %v want %q", name, r, want)
		}
	}
	o := fresh()
	o["expectedMerchant"] = "other"
	reason("merchant", o, tok, `token merchant "shop" does not match expected "other"`)
	o = fresh()
	delete(o, "expectedMerchant")
	reason("no merchant", o, tok, `does not match expected "undefined"`)
	o = fresh()
	delete(o, "amount")
	reason("no amount", o, tok, "settlement amount must be a positive integer in minor units")
	o = fresh()
	o["amount"] = json.Number("0")
	reason("zero amount", o, tok, "settlement amount must be a positive integer in minor units")
	o = fresh()
	o["amount"] = json.Number("501")
	reason("too much", o, tok, "settlement amount 501 exceeds the token's authorized amount 500")
	o = fresh()
	o["amount"] = json.Number("500")
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != true {
		t.Fatalf("exact amount: %v", r)
	}
	o = fresh()
	o["now"] = json.Number("4102444000001")
	reason("expired", o, tok, "the delegated payment token has expired")
	o = fresh()
	o["now"] = json.Number("4102444000000")
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != true {
		t.Fatalf("now == exp is still valid: %v", r)
	}
	o = fresh()
	o["now"] = math.Inf(1)
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != true {
		t.Fatalf("a non-finite now falls back to the wall clock: %v", r)
	}
	o = fresh()
	o["expectedSession"] = "zzz"
	reason("session", o, tok, `token session "s1" does not match expected "zzz"`)
	o["expectedSession"] = 5.0
	reason("session type", o, tok, `does not match expected "5"`)
	o["expectedSession"] = "s1"
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != true {
		t.Fatalf("session: %v", r)
	}
	o = fresh()
	o["expectedCurrency"] = "EUR"
	reason("currency", o, tok, `token currency "USD" does not match expected "EUR"`)
	o["expectedCurrency"] = 5.0
	reason("currency type strict", o, tok, "strict settlement requires expectedCurrency (fail closed)")
	o["strict"] = false
	reason("currency type", o, tok, `does not match expected "5"`)
	o = fresh()
	o["grant"] = map[string]any{}
	reason("grant alone", o, tok, "a grant was supplied without the pcActn to re-verify (fail closed)")
	o = fresh()
	o["pcActn"] = map[string]any{"other": json.Number("1")}
	reason("digest", o, tok, "pcactn_digest mismatch: the supplied proof is not the one that minted this token")
	o = fresh()
	o["pcActn"] = acpKillProof()
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != true || r["pcaResult"] != nil {
		t.Fatalf("matching proof: %v", r)
	}
	o["grant"] = "not an object"
	r, _ = AcpVerifyDelegatedPaymentToken(tok, o)
	pr, _ := r["pcaResult"].(map[string]any)
	if r["ok"] != false || r["reason"] != "bound proof failed to verify: wire: the PCActn and the grant must be objects" || pr["allow"] != false || pr["reason"] != "wire: the PCActn and the grant must be objects" {
		t.Fatalf("bound grant: %v", r)
	}
	// signature and shape
	bad := tok[:len(tok)-2] + "AA"
	if bad == tok {
		bad = tok[:len(tok)-2] + "BB"
	}
	reason("signature", fresh(), bad, "token signature did not verify: ")
	reason("not a token", fresh(), "abc", "token signature did not verify: ")
	reason("not a string", fresh(), 5.0, "token signature did not verify: ")
	o = fresh()
	o["verifyKey"] = "k"
	reason("key", o, tok, "token signature did not verify: Key must be a JWK")
	o = fresh()
	o["alg"] = "ES256"
	reason("alg", o, tok, `"alg" (Algorithm) Header Parameter value not allowed`)
	// strict settlement
	o = fresh()
	delete(o, "singleUse")
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["reason"] != "strict settlement requires a singleUse store (fail closed)" {
		t.Fatalf("no store: %v", r)
	}
	o["singleUse"] = "not a store"
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["reason"] != "strict settlement requires a singleUse store (fail closed)" {
		t.Fatalf("bad store: %v", r)
	}
	o = fresh()
	delete(o, "expectedCurrency")
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["reason"] != "strict settlement requires expectedCurrency (fail closed)" {
		t.Fatalf("no currency: %v", r)
	}
	o["expectedCurrency"] = ""
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["reason"] != "strict settlement requires expectedCurrency (fail closed)" {
		t.Fatalf("empty currency: %v", r)
	}
	o = fresh()
	o["strict"] = false
	delete(o, "singleUse")
	delete(o, "expectedCurrency")
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != true {
		t.Fatalf("lenient: %v", r)
	}
	o["singleUse"] = "x"
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != false || r["reason"] != "single-use store unavailable (fail closed)" || r["claims"] == nil {
		t.Fatalf("lenient with a non-store: %v", r)
	}
	o = fresh()
	o["singleUse"] = &acpKillStore{fail: true}
	if r, _ := AcpVerifyDelegatedPaymentToken(tok, o); r["ok"] != false || r["reason"] != "single-use store unavailable (fail closed)" || r["claims"] == nil {
		t.Fatalf("down store: %v", r)
	}
	if _, err := AcpVerifyDelegatedPaymentToken(tok, nil); err == nil || !strings.Contains(err.Error(), "reading 'strict'") {
		t.Fatalf("nil opts: %v", err)
	}
}

func acpKillB64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestAcpKillCompactVerify(t *testing.T) {
	seed := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	pub, _ := priv.Public().(ed25519.PublicKey)
	key := &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: pub}
	sign := func(header, payload string) string {
		prot, pay := acpKillB64(header), acpKillB64(payload)
		if strings.Contains(header, `"b64":false`) {
			pay = payload
		}
		return prot + "." + pay + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(prot+"."+pay)))
	}
	got, err := acpCompactVerify(sign(`{"alg":"EdDSA"}`, "hello"), key, "EdDSA")
	if err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	got, err = acpCompactVerify(sign(`{"alg":"EdDSA","crit":["b64"],"b64":false}`, "rawpayload"), key, "EdDSA")
	if err != nil || string(got) != "rawpayload" {
		t.Fatalf("b64 false: %q %v", got, err)
	}
	got, err = acpCompactVerify(sign(`{"alg":"EdDSA","crit":["b64"],"b64":true}`, "enc"), key, "EdDSA")
	if err != nil || string(got) != "enc" {
		t.Fatalf("b64 true: %q %v", got, err)
	}
	crit := `"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present`
	cases := []struct{ tok, want string }{
		{"a.b", "Invalid Compact JWS"},
		{"a.b.c.d", "Invalid Compact JWS"},
		{acpKillB64("{") + ".x.y", "JWS Protected Header is invalid"},
		{acpKillB64("[1]") + ".x.y", "JWS Protected Header is invalid"},
		{acpKillB64(`{"alg":"EdDSA","crit":"b64"}`) + ".x.y", crit},
		{acpKillB64(`{"alg":"EdDSA","crit":[]}`) + ".x.y", crit},
		{acpKillB64(`{"alg":"EdDSA","crit":[5]}`) + ".x.y", crit},
		{acpKillB64(`{"alg":"EdDSA","crit":[""]}`) + ".x.y", crit},
		{acpKillB64(`{"alg":"EdDSA","crit":["foo"]}`) + ".x.y", `Extension Header Parameter "foo" is not recognized`},
		{acpKillB64(`{"alg":"EdDSA","crit":["b64"]}`) + ".x.y", `The "b64" (base64url-encode payload) Header Parameter must be a boolean`},
		{acpKillB64(`{"alg":"EdDSA","crit":["b64"],"b64":"no"}`) + ".x.y", `The "b64" (base64url-encode payload) Header Parameter must be a boolean`},
		{acpKillB64(`{}`) + ".x.y", `JWS "alg" (Algorithm) Header Parameter missing or invalid`},
		{acpKillB64(`{"alg":""}`) + ".x.y", `JWS "alg" (Algorithm) Header Parameter missing or invalid`},
		{acpKillB64(`{"alg":5}`) + ".x.y", `JWS "alg" (Algorithm) Header Parameter missing or invalid`},
		{acpKillB64(`{"alg":"HS256"}`) + ".x.y", `"alg" (Algorithm) Header Parameter value not allowed`},
		{acpKillB64(`{"alg":"EdDSA"}`) + ".x.y", "signature verification failed"},
	}
	for _, c := range cases {
		if _, err := acpCompactVerify(c.tok, key, "EdDSA"); err == nil || err.Error() != c.want {
			t.Fatalf("%.50s: %v want %q", c.tok, err, c.want)
		}
	}
	if _, err := acpCompactVerify(sign(`{"alg":"EdDSA"}`, "x"), key, 5.0); err == nil || err.Error() != `"algorithms" option must be an array of strings` {
		t.Fatalf("alg option: %v", err)
	}
	if _, err := acpCompactVerify(sign(`{"alg":"EdDSA"}`, "x"), nil, "EdDSA"); err == nil || err.Error() != "signature verification failed" {
		t.Fatalf("nil key: %v", err)
	}
	if _, err := acpCompactVerify(sign(`{"alg":"EdDSA"}`, "x"), &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: make(ed25519.PublicKey, 32)}, "EdDSA"); err == nil {
		t.Fatal("wrong key")
	}
}

func TestAcpKillImportVerifyKey(t *testing.T) {
	sk, vk, pub := acpKillKeys()
	k, err := acpImportVerifyKey(vk)
	if err != nil || k.Kty != "OKP" || k.Crv != "Ed25519" || string(k.Ed25519) != string(pub) {
		t.Fatalf("%v %v", k, err)
	}
	k, err = acpImportVerifyKey(sk)
	if err != nil || string(k.Ed25519) != string(pub) {
		t.Fatalf("private jwk: %v %v", k, err)
	}
	k, err = acpImportVerifyKey(map[string]any{"kty": "oct", "k": acpKillB64("secret")})
	if err != nil || k.Kty != "oct" || string(k.HMAC) != "secret" {
		t.Fatalf("oct: %v %v", k, err)
	}
	e := base64.RawURLEncoding
	bad := []struct {
		key  any
		want string
	}{
		{"k", "Key must be a JWK"},
		{map[string]any{}, "Key must be a JWK"},
		{map[string]any{"kty": "oct"}, "Invalid JWK"},
		{map[string]any{"kty": "oct", "k": ""}, "Invalid JWK"},
		{map[string]any{"kty": "oct", "k": 5.0}, "Invalid JWK"},
		{map[string]any{"kty": "dsa"}, `Unsupported "kty" (Key Type) Parameter value`},
		{map[string]any{"kty": "EC", "crv": "Ed25519", "d": e.EncodeToString(make([]byte, 32))}, "Invalid private JWK for verification"},
		{map[string]any{"kty": "OKP", "crv": "P-256", "d": e.EncodeToString(make([]byte, 32))}, "Invalid private JWK for verification"},
		{map[string]any{"kty": "OKP", "crv": "Ed25519", "d": json.Number("5")}, "Invalid private JWK for verification"},
		{map[string]any{"kty": "OKP", "crv": "Ed25519", "d": e.EncodeToString(make([]byte, 31))}, "Invalid Ed25519 private key"},
		{map[string]any{"kty": "OKP", "crv": "Ed25519", "d": ""}, "Invalid JWK: a falsy private member"},
		{map[string]any{"kty": "OKP", "crv": "Ed25519", "x": e.EncodeToString(make([]byte, 31))}, "Invalid Ed25519 public key"},
	}
	for _, c := range bad {
		if _, err := acpImportVerifyKey(c.key); err == nil || err.Error() != c.want {
			t.Fatalf("%v: %v want %q", c.key, err, c.want)
		}
	}
}

func TestAcpKillParseClaims(t *testing.T) {
	good := `{"typ":"acp-delegated-payment","ver":1,"jti":"j","session":"s","merchant":"m","amount":5,"currency":"USD","iat":1,"exp":2,"paymentMethod":{"type":"card"},"humanPresent":false,"pca":{"digest":"d","aud":"a","grant_ref":"g","leaf_holder":"h","verb":"v","resource":"r","params_digest":"p"}}`
	if acpParseClaims([]byte(good)) == nil {
		t.Fatal("well-formed claims rejected")
	}
	swap := func(from, to string) string {
		if !strings.Contains(good, from) {
			t.Fatalf("no %q", from)
		}
		return strings.Replace(good, from, to, 1)
	}
	for _, bad := range []string{
		"{", "[]", `"x"`, swap(`"acp-delegated-payment"`, `"other"`), swap(`"ver":1`, `"ver":2`), swap(`"ver":1`, `"ver":"1"`),
		swap(`"jti":"j"`, `"jti":""`), swap(`"jti":"j"`, `"jti":5`), swap(`"session":"s"`, `"session":""`), swap(`"merchant":"m"`, `"merchant":""`),
		swap(`"currency":"USD"`, `"currency":""`), swap(`"amount":5`, `"amount":0`), swap(`"amount":5`, `"amount":1.5`), swap(`"iat":1`, `"iat":"1"`),
		swap(`"exp":2`, `"exp":"2"`), swap(`"humanPresent":false`, `"humanPresent":"no"`), swap(`"paymentMethod":{"type":"card"}`, `"paymentMethod":{"type":5}`),
		swap(`"paymentMethod":{"type":"card"}`, `"paymentMethod":5`), swap(`"digest":"d"`, `"digest":5`), swap(`"params_digest":"p"`, `"params_digest":5`),
		swap(`"pca":{`, `"pcb":{`), swap(`"pca":{"digest":"d","aud":"a","grant_ref":"g","leaf_holder":"h","verb":"v","resource":"r","params_digest":"p"}`, `"pca":5`),
		swap(`"leaf_holder":"h",`, ``), swap(`"verb":"v",`, ``), swap(`"resource":"r",`, ``), swap(`"aud":"a",`, ``), swap(`"grant_ref":"g",`, ``),
	} {
		if c := acpParseClaims([]byte(bad)); c != nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestAcpKillToAllowance(t *testing.T) {
	claims := func() map[string]any {
		return map[string]any{"amount": json.Number("500"), "currency": "USD", "merchant": "shop", "session": "s1", "exp": json.Number("1700000000000")}
	}
	a, err := AcpToAllowance(claims())
	if err != nil {
		t.Fatal(err)
	}
	if a["reason"] != "one_time" || a["max_amount"] != json.Number("500") || a["currency"] != "usd" || a["checkout_session_id"] != "s1" || a["merchant_id"] != "shop" || a["expires_at"] != "2023-11-14T22:13:20.000Z" {
		t.Fatalf("%v", a)
	}
	if _, err := AcpToAllowance(nil); err == nil || !strings.Contains(err.Error(), "reading 'amount'") {
		t.Fatalf("nil: %v", err)
	}
	mod := func(f func(c map[string]any)) map[string]any { c := claims(); f(c); return c }
	cases := []struct {
		c    map[string]any
		want string
	}{
		{mod(func(c map[string]any) { delete(c, "amount") }), "amount must be a positive integer in minor units"},
		{mod(func(c map[string]any) { c["currency"] = "US" }), "currency must be a three-letter ISO-4217 code"},
		{mod(func(c map[string]any) { c["currency"] = "USDX" }), "currency must be a three-letter ISO-4217 code"},
		{mod(func(c map[string]any) { c["currency"] = "U1D" }), "currency must be a three-letter ISO-4217 code"},
		{mod(func(c map[string]any) { c["currency"] = 5.0 }), "currency must be a three-letter ISO-4217 code"},
		{mod(func(c map[string]any) { delete(c, "currency") }), "currency must be a three-letter ISO-4217 code"},
		{mod(func(c map[string]any) { c["merchant"] = "" }), "merchant_id must be 1 to 256 characters"},
		{mod(func(c map[string]any) { c["merchant"] = strings.Repeat("m", 257) }), "merchant_id must be 1 to 256 characters"},
		{mod(func(c map[string]any) { c["merchant"] = 5.0 }), "merchant_id must be 1 to 256 characters"},
		{mod(func(c map[string]any) { c["session"] = "" }), "checkout_session_id is required"},
		{mod(func(c map[string]any) { delete(c, "session") }), "checkout_session_id is required"},
		{mod(func(c map[string]any) { c["exp"] = "x" }), "expiry is not a valid time"},
		{mod(func(c map[string]any) { delete(c, "exp") }), "expiry is not a valid time"},
		{mod(func(c map[string]any) { c["exp"] = json.Number("8640000000000001") }), "expiry is not a valid time"},
	}
	for _, c := range cases {
		if _, err := AcpToAllowance(c.c); err == nil || err.Error() != "allowance: "+c.want {
			t.Fatalf("%v: %v want %q", c.c, err, c.want)
		}
	}
	ok := mod(func(c map[string]any) { c["merchant"] = strings.Repeat("m", 256); c["currency"] = "eUr" })
	if a, err := AcpToAllowance(ok); err != nil || a["currency"] != "eur" {
		t.Fatalf("limits: %v %v", a, err)
	}
	// ISO timestamps
	iso := map[float64]string{
		8.64e15: "+275760-09-13T00:00:00.000Z", -62167219200000: "0000-01-01T00:00:00.000Z", 253402300800000: "+010000-01-01T00:00:00.000Z",
		-62198755200000: "-000001-01-01T00:00:00.000Z", 1700000000001.9: "2023-11-14T22:13:20.001Z", 0: "1970-01-01T00:00:00.000Z",
		253402300799999: "9999-12-31T23:59:59.999Z",
	}
	for ms, want := range iso {
		if got, ok := acpISO(ms); !ok || got != want {
			t.Fatalf("acpISO(%v)=%q,%v want %q", ms, got, ok, want)
		}
	}
	for _, ms := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 8.64e15 + 2, -8.64e15 - 2} {
		if got, ok := acpISO(ms); ok || got != "" {
			t.Fatalf("acpISO(%v)=%q,%v", ms, got, ok)
		}
	}
}
