package pca

import (
	"math"
	"testing"
)

func TestWalletDeliveryKillEncodeURIComponent(t *testing.T) {
	// Every unreserved range includes both of its end points.
	if got, err := walletEncodeURIComponent("AZaz09-_.!~*'()"); err != nil || got != "AZaz09-_.!~*'()" {
		t.Fatalf("got %q %v", got, err)
	}
	if got, err := walletEncodeURIComponent("a b/é"); err != nil || got != "a%20b%2F%C3%A9" {
		t.Fatalf("got %q %v", got, err)
	}
	// A lone surrogate (as WTF-8 bytes) cannot be encoded.
	got, err := walletEncodeURIComponent("\xed\xa0\x80")
	if err == nil || err.Error() != "URI malformed" || got != "" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestWalletDeliveryKillJSONTextRefusesUnencodable(t *testing.T) {
	got, err := walletJSONText(math.NaN())
	if err == nil || got != "" {
		t.Fatalf("NaN is not JSON: %q %v", got, err)
	}
	if got, err := walletJSONText(map[string]any{"b": "<&>", "a": 1}); err != nil || got != `{"a":1,"b":"<&>"}` {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestWalletDeliveryKillQuestionTextErrors(t *testing.T) {
	q := map[string]any{"type": "pca.intent.question", "question_id": "q1"}
	body, err := WalletQuestionText(q, 5)
	if err == nil || body != nil {
		t.Fatalf("a non-string site name is refused: %v %v", body, err)
	}
	bad := map[string]any{"type": "pca.intent.question", "question_id": "\xed\xa0\x80", "inbox_url": "https://wallet.example/inbox"}
	body, err = WalletQuestionText(bad, "Shop")
	if err == nil || err.Error() != "URI malformed" || body != nil {
		t.Fatalf("an unencodable question id is refused: %v %v", body, err)
	}
}

func TestWalletDeliveryKillTextChannelReportsTextError(t *testing.T) {
	sent := false
	ch := WalletQuestionTextChannel("email", "Shop", func(map[string]string) error { sent = true; return nil })
	out := ch.Notify(map[string]any{"type": "pca.intent.question", "question_id": "\xed\xa0\x80", "inbox_url": "https://wallet.example/inbox"})
	if out["delivered"] != false || out["reason"] != "URI malformed" || sent {
		t.Fatalf("got %v sent=%v", out, sent)
	}
	if _, has := out["payload"]; has {
		t.Fatalf("no payload when the text could not be built: %v", out)
	}
}

func TestWalletDeliveryKillWebhookFailures(t *testing.T) {
	called := false
	fetch := func(string, WalletFetchInit) (bool, int, error) { called = true; return true, 200, nil }
	ch := WalletQuestionWebhookChannel("https://wallet.example/hook", nil, fetch)
	out := ch.Notify(map[string]any{"question_id": "q1", "bad": math.NaN()})
	if out["delivered"] != false || out["reason"] == nil || out["reason"] == "" || called {
		t.Fatalf("an unencodable notice is not sent: %v called=%v", out, called)
	}
	none := WalletQuestionWebhookChannel("https://wallet.example/hook", nil, nil)
	out = none.Notify(map[string]any{"question_id": "q1"})
	if out["delivered"] != false || out["reason"] != "no fetch available: pass a FetchLike transport" {
		t.Fatalf("got %v", out)
	}
}

func TestWalletDeliveryKillVerifyUsesFirstMatchingKey(t *testing.T) {
	r := killFixIntentRequired(t)
	other := killFixKey("other-site")
	keys := []any{r.Keys[0], map[string]any{"kid": "site-1", "alg": "ed25519", "pk": other.Public}}
	if v := WalletVerifyIntentRequired(r.Signed, keys, jsNumber(float64(r.Now))); v["ok"] != true {
		t.Fatalf("the first key with the kid decides: %v", v)
	}
	swapped := []any{keys[1], keys[0]}
	if v := WalletVerifyIntentRequired(r.Signed, swapped, jsNumber(float64(r.Now))); v["ok"] != false || v["reason"] != "site signature invalid" {
		t.Fatalf("a wrong first key with the kid refuses: %v", v)
	}
}
