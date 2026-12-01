package pca

import (
	"strings"
	"testing"
)

func p4xWbaTag() string { return `;tag="` + WebBotAuthDirectorySignatureTag + `"` }

const p4xWbaWrongTag = `sig2=("@authority";req);created=1;expires=2;keyid="k";tag="x"`

func p4xWbaBody(t *testing.T, dir map[string]any) string {
	t.Helper()
	var sb strings.Builder
	if err := agentcardStringify(&sb, dir); err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

func TestP4xWbaResolveFromDirectoryNeedsKeys(t *testing.T) {
	if k, err := WebBotAuthResolveFromDirectory(map[string]any{}, "x"); err == nil || k != nil || err.Error() != "directory.keys.find is not a function" {
		t.Fatalf("%v %v", k, err)
	}
}

func TestP4xWbaSignDirectoryNeedsKeysArray(t *testing.T) {
	_, dir, _ := l2dDirFixture(t)
	_, err := WebBotAuthSignDirectory(map[string]any{"authority": "example.com", "directory": dir})
	if err == nil || err.Error() != "input.keys.length is not a number" {
		t.Fatalf("%v", err)
	}
}

// A non-finite validity bound (an out-of-range exponent reads as infinity, negative too) makes the key malformed.
func TestP4xWbaParseKeyDirectoryRefusesNegativeInfinityBounds(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	for _, f := range []string{"nbf", "exp"} {
		text := strings.Replace(body, `[{`, `[{"`+f+`":-1e999,`, 1)
		if text == body {
			t.Fatal("precondition: the key object was not found")
		}
		if _, err := WebBotAuthParseKeyDirectory(text); err == nil || err.Error() != "directory contains a malformed key" {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A refused entry does not stop the scan: a later entry still decides the reported reason.
func TestP4xWbaVerifyDirectoryScanContinuesPastRefusedEntries(t *testing.T) {
	kp, _, body := l2dDirFixture(t)
	thumb := wbaThumbprintOfX(kp.Public)
	now := map[string]any{"now": float64(1)}
	for name, first := range map[string]string{
		"created in the future": `sig1=("@authority";req);created=100;expires=200;keyid="k"` + p4xWbaTag(),
		"no signature bytes":    `sig1=("@authority";req);created=1;expires=100;keyid="` + thumb + `"` + p4xWbaTag(),
	} {
		if got := l2dVerifyReason(t, l2dVerifyInput(body, first+", "+p4xWbaWrongTag, now)); got != "wrong tag" {
			t.Errorf("%s: %q", name, got)
		}
		if got := l2dVerifyReason(t, l2dVerifyInput(body, first, now)); got == "wrong tag" || got == "no signature entry" {
			t.Errorf("%s alone: %q", name, got)
		}
	}
}

// The first directory key with the thumbprint is the one whose window applies.
func TestP4xWbaVerifyDirectoryFirstMatchingKeyWins(t *testing.T) {
	kp, dir, _ := l2dDirFixture(t)
	k0 := dir["keys"].([]any)[0].(map[string]any)
	a, b := map[string]any{}, map[string]any{}
	for k, v := range k0 {
		a[k], b[k] = v, v
	}
	a["nbf"] = float64(10)
	body := p4xWbaBody(t, map[string]any{"keys": []any{a, b}})
	entry := `sig1=("@authority";req);created=1;expires=100;keyid="` + wbaThumbprintOfX(kp.Public) + `"` + p4xWbaTag()
	if got := l2dVerifyReason(t, l2dVerifyInput(body, entry, map[string]any{"now": float64(1)})); got != "directory key is outside its validity window" {
		t.Fatalf("%q", got)
	}
}

// nbf is checked as now + skew >= nbf.
func TestP4xWbaVerifyDirectoryNotBeforeAddsTheSkew(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := b64.DecodeString(kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := WebBotAuthBuildKeyDirectory([]any{map[string]any{"publicKey": pub, "nbf": float64(10)}})
	if err != nil {
		t.Fatal(err)
	}
	entry := `sig1=("@authority";req);created=1;expires=100;keyid="` + wbaThumbprintOfX(kp.Public) + `"` + p4xWbaTag()
	in := l2dVerifyInput(p4xWbaBody(t, dir), entry, map[string]any{"now": float64(8), "clockSkewSec": float64(3)})
	if got := l2dVerifyReason(t, in); got != "no valid signature bytes for the label" {
		t.Fatalf("%q", got)
	}
}

func p4xWbaFetch(body string, headers map[string]string, status int) WebBotAuthFetchFunc {
	return func(string, map[string]any) (*WebBotAuthFetchResponse, error) {
		return &WebBotAuthFetchResponse{Status: status, Body: body, Headers: headers}, nil
	}
}

// A required signature with no signature headers is refused as missing them (an absent header reads as empty).
func TestP4xWbaFetchRequireSignatureWithoutHeaders(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	u := "https://example.com" + WebBotAuthWellKnownDirectoryPath
	f := p4xWbaFetch(body, map[string]string{"content-type": WebBotAuthDirectoryContentType}, 200)
	_, err := WebBotAuthFetchKeyDirectory(u, map[string]any{"fetch": f, "requireSignature": true})
	if err == nil || err.Error() != "directory signature: missing signature-input or signature header" {
		t.Fatalf("%v", err)
	}
}

// The default body limit is 65536 bytes: one more is too large.
func TestP4xWbaFetchDefaultLimitRefusesOneByteOver(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	padded := body + strings.Repeat(" ", 65537-len(body))
	u := "https://example.com" + WebBotAuthWellKnownDirectoryPath
	f := p4xWbaFetch(padded, map[string]string{"content-type": WebBotAuthDirectoryContentType}, 200)
	if _, err := WebBotAuthFetchKeyDirectory(u, map[string]any{"fetch": f}); err == nil || err.Error() != "directory response is too large" {
		t.Fatalf("%v", err)
	}
}
