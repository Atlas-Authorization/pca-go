package pca

import "testing"

// An empty inbox_url is no inbox: the text keeps the plain last line.
func TestN4xWalletQuestionTextEmptyInbox(t *testing.T) {
	n := map[string]any{"type": "pca.intent.question", "question_id": "q1", "inbox_url": ""}
	got, err := WalletQuestionText(n, "Shop")
	if err != nil {
		t.Fatal(err)
	}
	want := "Shop has a question about your request\n\nOpen your wallet to answer."
	if got["text"] != want {
		t.Fatalf("got %q", got["text"])
	}
}
