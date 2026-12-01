package pca

import (
	"math"
	"testing"
)

func TestK16xAgentcardJCSRefusalsReturnNoText(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		msg  string
	}{
		{"lone surrogate string", "\xed\xa0\x80", "jcs: lone surrogate in string"},
		{"lone surrogate key", map[string]any{"\xed\xa0\x80": 1.0}, "jcs: lone surrogate in key"},
		{"unsupported type", struct{}{}, "jcs: unsupported type struct {}"},
		{"nan", math.NaN(), "jcs: non-finite number"},
		{"inf", math.Inf(1), "jcs: non-finite number"},
		{"nested refusal", []any{[]any{math.NaN()}}, "jcs: non-finite number"},
	} {
		if s, err := agentcardJCS(c.v, 1); s != "" || err == nil || err.Error() != c.msg {
			t.Errorf("%s: %q %v", c.name, s, err)
		}
	}
}

func TestK16xAgentcardProviderShape(t *testing.T) {
	c := n4uCard()
	c["provider"] = "acme"
	if p := AgentCardValidate1(c); len(p) != 1 || p[0] != "$.provider: must be an object" {
		t.Errorf("a non-object provider: %v", p)
	}
	c["provider"] = map[string]any{}
	if p := AgentCardValidate1(c); len(p) != 2 || p[0] != "$.provider.url: required non-empty string" || p[1] != "$.provider.organization: required non-empty string" {
		t.Errorf("an empty provider: %v", p)
	}
	c["provider"] = map[string]any{"url": "u", "organization": "o"}
	if p := AgentCardValidate1(c); len(p) != 0 {
		t.Errorf("a complete provider: %v", p)
	}
}

func TestK16xAgentcardBuildNeedsAName(t *testing.T) {
	out, err := AgentCardBuild(map[string]any{"id": "a"}, map[string]any{})
	if out != nil || err == nil || err.Error() != "buildAgentCard: name is required" {
		t.Errorf("%v %v", out, err)
	}
}

func TestK16xAgentcardRegistryEntryNullInputs(t *testing.T) {
	if out, err := AgentCardToRegistryEntry(map[string]any{}, nil); out != nil || err == nil || err.Error() != "Cannot read properties of null (reading 'attestations')" {
		t.Errorf("nil facts: %v %v", out, err)
	}
	if out, err := AgentCardToRegistryEntry(nil, map[string]any{}); out != nil || err == nil || err.Error() != "Cannot read properties of null (reading 'url')" {
		t.Errorf("nil card: %v %v", out, err)
	}
}

func TestK16xAgentcardWellKnownURLSpecialWithoutSlashes(t *testing.T) {
	p := AgentCardWellKnownPath
	if got, ok := agentcardWellKnownURL("https:example.com/x", p); !ok || got != "https://example.com"+p {
		t.Errorf("a special scheme needs no slashes: (%q,%v)", got, ok)
	}
}
