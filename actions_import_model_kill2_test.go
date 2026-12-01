package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestN3yAimQuoteHighFollowedByLowIsNotPaired(t *testing.T) {
	// U+DC00 is a low surrogate: it never opens a pair, even when another low surrogate follows
	if got := aisJSONQuote("\xed\xb0\x80\xed\xb0\x80"); got != `"\udc00\udc00"` {
		t.Fatalf("got %q", got)
	}
	// U+E000 is outside the surrogate range
	if got := aisJSONQuote(""); got != "\"\"" {
		t.Fatalf("got %q", got)
	}
}

func TestN3yAimErrorClippedAt200(t *testing.T) {
	msg := strings.Repeat("e", 201)
	res, err := ActionSuggestWithModels(map[string]any{"verb": "v"}, []ActionModelAdapter{
		{ID: "a", Complete: func(map[string]any) (any, error) { return nil, errors.New(msg) }},
	}, Registry{})
	if err != nil {
		t.Fatal(err)
	}
	e := res["errors"].([]any)[0].(map[string]any)
	if e["error"] != strings.Repeat("e", 200) {
		t.Fatalf("got %v", e["error"])
	}
}

func TestN3yAimNonStringReplyIsStringified(t *testing.T) {
	res, err := ActionSuggestWithModels(map[string]any{"verb": "v"}, []ActionModelAdapter{
		{ID: "a", Complete: func(map[string]any) (any, error) { return true, nil }},
	}, Registry{})
	if err != nil {
		t.Fatal(err)
	}
	want, err := HashCanonical(map[string]any{"d": aimModelPromptVersion, "out": "true"})
	if err != nil {
		t.Fatal(err)
	}
	got := res["models"].([]any)[0].(map[string]any)["output_digest"]
	if got != want {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestN3yAimTransportFailureNeverReadsTheResponse(t *testing.T) {
	cfg := NewActionModelConfig("openai", "m", "k")
	req := map[string]any{"system": "s", "user": "u", "temperature": jsNumber(0)}
	for name, fetch := range map[string]ActionModelFetch{
		"error with a response": func(string, map[string]any) (*ActionModelResponse, error) {
			return &ActionModelResponse{OK: true, JSON: func() (any, error) { return nil, nil }}, errors.New("secret k")
		},
		"no response": func(string, map[string]any) (*ActionModelResponse, error) { return nil, nil },
	} {
		_, err := ActionProviderAdapter(cfg, fetch, 1).Complete(req)
		if err == nil || err.Error() != "openai request failed" {
			t.Fatalf("%s: got %v", name, err)
		}
	}
}
