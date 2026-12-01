package pca

import "testing"

func TestGuardedEngineRecordsChatHistory(t *testing.T) {
	ag, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "g", Permissions: map[string][]string{"files": {"read"}}, Aud: "rs"})
	if err != nil {
		t.Fatal(err)
	}
	chat := GuardedEngine(ag, func(any) (any, error) { return "ok", nil })
	if _, err := chat(map[string]any{"chatHistory": []any{map[string]any{"role": "user", "content": "hi"}}}); err != nil {
		t.Fatal(err)
	}
	rs := ag.Provenance.Receipts()
	if len(rs) != 1 || rs[0]["origin"] != "principal" {
		t.Fatalf("chat history was not recorded: %v", rs)
	}
}
