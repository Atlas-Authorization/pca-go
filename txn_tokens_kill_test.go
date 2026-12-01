package pca

import (
	"crypto/ed25519"
	"regexp"
	"strings"
	"testing"
	"time"
)

var txnKillSeed = []byte("0123456789abcdef0123456789abcdef")

func txnKillArgs() TxnTokenArgs {
	return TxnTokenArgs{Profile: "legacy", Issuer: "iss", IssuerSeed: txnKillSeed,
		Action: map[string]any{"verb": "v", "resource": "r", "aud": "a"},
		Chain:  []any{map[string]any{"issuer": "root", "holder": "h"}}}
}

func TestToTransactionTokenRefusalsReturnNoToken(t *testing.T) {
	for name, c := range map[string]struct {
		mut  func(a *TxnTokenArgs)
		want string
	}{
		"issuer":  {func(a *TxnTokenArgs) { a.Issuer = "" }, "toTransactionToken: `issuer` is required"},
		"chain":   {func(a *TxnTokenArgs) { a.Chain = nil }, "subActChain: chain must be a non-empty CapabilityChain"},
		"seed":    {func(a *TxnTokenArgs) { a.IssuerSeed = []byte("short") }, "toTransactionToken: a raw Ed25519 secret key must be 32 bytes"},
		"profile": {func(a *TxnTokenArgs) { a.Profile = "other" }, "toTransactionToken: profile must be legacy or draft-11"},
	} {
		a := txnKillArgs()
		c.mut(&a)
		tok, err := ToTransactionToken(a)
		if err == nil || err.Error() != c.want || tok != "" {
			t.Fatalf("%s: token %q err %v", name, tok, err)
		}
	}
}

func TestToTransactionTokenUsesTheGivenClock(t *testing.T) {
	a := txnKillArgs()
	a.Now = func() time.Time { return time.UnixMilli(1_700_000_123_999) }
	tok, err := ToTransactionToken(a)
	if err != nil {
		t.Fatal(err)
	}
	_, p := txnDecode(tok)
	if p["iat"] != float64(1_700_000_123) || p["exp"] != float64(1_700_000_243) {
		t.Fatalf("iat/exp %v %v", p["iat"], p["exp"])
	}
}

func TestRandomUUIDIsVersion4(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for i := 0; i < 200; i++ {
		if u := randomUUID(); !re.MatchString(u) {
			t.Fatalf("not a v4 uuid: %s", u)
		}
	}
}

func txnKillSigned(t *testing.T, kv ...any) string {
	t.Helper()
	header, err := jsonObject("alg", "EdDSA", "typ", TxnTokenTypLegacy)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jsonObject(kv...)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SignCompactEdDSA(header, payload, txnKillSeed)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestFromTransactionTokenRefusesMalformedTctxAndMissingIdentifier(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(txnKillSeed).Public().(ed25519.PublicKey)
	now := 1000.0
	check := func(tok string, o TxnVerifyOptions, want string) {
		t.Helper()
		o.Profile, o.NowSec = "legacy", &now
		_, err := FromTransactionToken(tok, pub, o)
		if want == "" {
			if err != nil {
				t.Fatalf("want ok, got %v", err)
			}
			return
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
	tctx2, _ := jsonObject("verb", "v", "resource", "r")
	tctx3, _ := jsonObject("verb", "v", "resource", "r", "aud", "a")
	unchecked := TxnVerifyOptions{ReplayUnchecked: true}
	check(txnKillSigned(t, "exp", jsNumber(2000), "sub", "s", "tctx", tctx2), unchecked, "missing or malformed `tctx`")
	check(txnKillSigned(t, "exp", jsNumber(2000), "sub", "s", "tctx", tctx3), unchecked, "")
	seen := TxnVerifyOptions{SeenTxn: func(string, float64) (bool, error) { return false, nil }}
	check(txnKillSigned(t, "exp", jsNumber(2000), "sub", "s", "tctx", tctx3, "jti", ""), seen, "no transaction identifier to check for replay")
	check(txnKillSigned(t, "exp", jsNumber(2000), "sub", "s", "tctx", tctx3), seen, "no transaction identifier to check for replay")
}
