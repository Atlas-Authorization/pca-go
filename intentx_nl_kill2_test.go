package pca

import "testing"

func TestM4xNLFacadeCompilerNilCatalogCompilesWithBuiltin(t *testing.T) {
	c := IntentNLFacadeCompiler("nl", "fam", nil, func(string) (string, error) {
		return `{"permissions":{"gmail":["send"]},"limits":{}}`, nil
	})
	out, err := c.Compile(map[string]any{"text": "send mail"})
	if err != nil {
		t.Fatalf("a nil catalog falls back to the built-in one: %v", err)
	}
	if out["compiler"] != "nl" {
		t.Fatalf("unexpected output %v", out)
	}
	for _, n := range ixL(out["notes"]) {
		if n == "no grantable permission" {
			t.Fatalf("gmail.send is a built-in verb: %v", out)
		}
	}
}
