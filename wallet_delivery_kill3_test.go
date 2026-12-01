package pca

import "testing"

func TestP7xWebhookChannelEnabledForAOneCharacterURL(t *testing.T) {
	fetch := func(string, WalletFetchInit) (bool, int, error) { return true, 200, nil }
	if ch := WalletQuestionWebhookChannel("x", nil, fetch); !ch.Enabled {
		t.Fatal("a one-character url is configured")
	}
	ch := WalletQuestionWebhookChannel("", nil, fetch)
	if ch.Enabled {
		t.Fatal("an empty url is not configured")
	}
	if out := ch.Notify(map[string]any{"question_id": "q"}); out["delivered"] != false || out["reason"] != "webhook channel not configured" {
		t.Fatalf("%v", out)
	}
}
