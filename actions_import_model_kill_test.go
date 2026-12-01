package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestKillAisJSONQuoteBoundaries(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{" ", `" "`},
		{"\x1f", `"\u001f"`},
		{"\x01", `"\u0001"`},
		{"\x7f", "\"\x7f\""},
		{"\b\f\n\r\t", `"\b\f\n\r\t"`},
		{`a"b\c`, `"a\"b\\c"`},
		{"\U00010000", "\"\U00010000\""},
		{"\U0010FFFF", "\"\U0010FFFF\""},
		{"x\U0001F600", "\"x\U0001F600\""},
		{"\xed\xa0\x80", `"\ud800"`},
		{"\xed\xa0\x80a", `"\ud800a"`},
		{"\xed\xb0\x80", `"\udc00"`},
		{"\xed\xbf\xbf", `"\udfff"`},
		{"\xed\xa0\x80\xed\xa0\x80", `"\ud800\ud800"`},
		{"\xed\xa0\x80\uE000", "\"\\ud800\uE000\""},
		{"\xed\xaf\xbf", `"\udbff"`},
	} {
		if got := aisJSONQuote(c.in); got != c.want {
			t.Fatalf("%q: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestKillActionModelBuildRequestClips(t *testing.T) {
	d := map[string]any{"verb": "v", "title": strings.Repeat("a", 121), "description": strings.Repeat("b", 301)}
	user := ActionModelBuildRequest(d, Registry{})["user"].(string)
	want := "\nTitle: " + strings.Repeat("a", 120) + "\nDescription: " + strings.Repeat("b", 300) + "\n"
	if !strings.Contains(user, want) {
		t.Fatalf("clip lengths wrong: %q", user)
	}
}

func TestKillActionModelParseTraitListSkipsNonStrings(t *testing.T) {
	reg := Registry{"": TraitDef{}, "a": TraitDef{}}
	got := ActionModelParseTraitList(`[1, "a"]`, reg)
	if !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("got %v", got)
	}
}

func TestKillActionSuggestWithModelsDigestErrors(t *testing.T) {
	if _, err := ActionSuggestWithModels(map[string]any{"verb": "v"}, nil, Registry{"\xed\xa0\x80": TraitDef{}}); err == nil {
		t.Fatal("a lone surrogate in the vocabulary must fail the prompt digest")
	}
	if _, err := ActionSuggestWithModels(map[string]any{"verb": "\xed\xa0\x80"}, nil, Registry{}); err == nil {
		t.Fatal("a lone surrogate in the request must fail the input digest")
	}
}

func TestKillActionSuggestWithModelsContainsPanicsAndClipsID(t *testing.T) {
	long := strings.Repeat("m", 129)
	res, err := ActionSuggestWithModels(map[string]any{"verb": "v"}, []ActionModelAdapter{
		{ID: "p", Complete: func(map[string]any) (any, error) { panic("boom") }},
		{ID: long, Complete: func(map[string]any) (any, error) { return nil, fmt.Errorf("bad") }},
	}, Registry{})
	if err != nil {
		t.Fatal(err)
	}
	errs := res["errors"].([]any)
	if len(errs) != 2 || len(res["models"].([]any)) != 0 {
		t.Fatalf("got %v", res)
	}
	e0 := errs[0].(map[string]any)
	if e0["model"] != "p" || e0["error"] != "boom" {
		t.Fatalf("panic entry: %v", e0)
	}
	e1 := errs[1].(map[string]any)
	if e1["model"] != strings.Repeat("m", 128) || e1["error"] != "bad" {
		t.Fatalf("clip entry: %v", e1)
	}
}

func TestKillActionProviderAdapterTimeout(t *testing.T) {
	for _, c := range []struct {
		in   int
		want string
	}{{1, "1"}, {5, "5"}, {0, "30000"}, {-1, "30000"}} {
		var got any
		fetch := func(url string, init map[string]any) (*ActionModelResponse, error) {
			got = init["timeout_ms"]
			return &ActionModelResponse{OK: false, Status: jsNumber(500)}, nil
		}
		ad := ActionProviderAdapter(NewActionModelConfig("openai", "m", "k"), fetch, c.in)
		if _, err := ad.Complete(map[string]any{"system": "s", "user": "u", "temperature": jsNumber(0)}); err == nil {
			t.Fatal("expected the HTTP error")
		}
		if fmt.Sprint(got) != c.want {
			t.Fatalf("timeout %d: got %v want %s", c.in, got, c.want)
		}
	}
}
