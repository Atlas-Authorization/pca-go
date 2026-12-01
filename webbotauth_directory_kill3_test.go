package pca

import (
	"strings"
	"testing"
)

func TestM1xWbaVerifyDirectoryQuotedCreatedIsNotANumber(t *testing.T) {
	_, _, body := l2dDirFixture(t)
	tag := `;tag="` + WebBotAuthDirectorySignatureTag + `"`
	entry := `sig1=("@authority";req);created="5";expires=2` + tag
	if got := l2dVerifyReason(t, l2dVerifyInput(body, entry, map[string]any{"now": float64(1)})); got != "created and expires are required" {
		t.Fatalf("got %q", got)
	}
}

// A key whose exp passed only within the clock skew is still inside its window: now - skew <= exp.
func TestM1xWbaVerifyDirectoryKeyExpiryUsesSkewBackwards(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := b64.DecodeString(kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := WebBotAuthBuildKeyDirectory([]any{map[string]any{"publicKey": pub, "exp": float64(100)}})
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	if err := agentcardStringify(&sb, dir); err != nil {
		t.Fatal(err)
	}
	entry := `sig1=("@authority";req);created=1;expires=120;keyid="` + wbaThumbprintOfX(kp.Public) + `";tag="` + WebBotAuthDirectorySignatureTag + `"`
	in := l2dVerifyInput(sb.String(), entry, map[string]any{"now": float64(105), "clockSkewSec": float64(10)})
	if got := l2dVerifyReason(t, in); got != "no valid signature bytes for the label" {
		t.Fatalf("got %q", got)
	}
}

// A typed nil fetch function is not a fetch function: the default is used.
func TestM1xWbaFetchKeyDirectoryTypedNilFetchUsesTheDefault(t *testing.T) {
	var nilFetch WebBotAuthFetchFunc
	if _, err := WebBotAuthFetchKeyDirectory("https://127.0.0.1:1"+WebBotAuthWellKnownDirectoryPath, map[string]any{"fetch": nilFetch, "timeoutMs": float64(2000)}); err == nil {
		t.Fatal("a closed port must be an error")
	}
}
