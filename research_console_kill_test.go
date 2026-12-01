package pca

import "testing"

func TestEventFromPCActnKillNoVerbNoResource(t *testing.T) {
	p := map[string]any{"cap_chain": []any{}, "action": map[string]any{"resource": "r1"}}
	e, err := EventFromPCActn(p, "auto", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := e["verb"]; has {
		t.Fatalf("an action with no verb must yield an event with no verb key: %v", e)
	}
	if e["resource"] != "r1" {
		t.Fatalf("resource: %v", e["resource"])
	}
	p["action"] = map[string]any{"verb": "read"}
	e, err = EventFromPCActn(p, "auto", nil)
	if err != nil {
		t.Fatal(err)
	}
	if e["verb"] != "read" {
		t.Fatalf("verb: %v", e["verb"])
	}
	if _, has := e["resource"]; has {
		t.Fatalf("an action with no resource must yield no resource key: %v", e)
	}
}
