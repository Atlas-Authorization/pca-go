package pca

import (
	"math"
	"strings"
	"testing"
)

func n4uNest(n int, arr bool) any {
	var v any = "x"
	for i := 0; i < n; i++ {
		if arr {
			v = []any{v}
		} else {
			v = map[string]any{"a": v}
		}
	}
	return v
}

func n4uCard() map[string]any {
	return map[string]any{
		"name": "n", "description": "d", "version": "1",
		"supportedInterfaces": []any{map[string]any{"url": "u", "protocolBinding": "b", "protocolVersion": "1"}},
		"capabilities":        map[string]any{},
		"defaultInputModes":   []any{"a"},
		"defaultOutputModes":  []any{"a"},
		"skills":              []any{map[string]any{"id": "i", "name": "n", "description": "d", "tags": []any{}}},
	}
}

// A refusal carries no text: the string half of every refusal is empty, so no caller can read a stale value.
func TestAgentcardKill2RefusalsCarryNoText(t *testing.T) {
	if s, err := agentcardJSON(make(chan int)); s != "" || err == nil || err.Error() != "not serializable: chan int" {
		t.Fatalf("%q %v", s, err)
	}
	for _, arr := range []bool{true, false} {
		if s, err := agentcardJCS(n4uNest(64, arr), 1); err != nil || s == "" {
			t.Fatalf("64 deep (arr=%v): %q %v", arr, s, err)
		}
		if s, err := agentcardJCS(n4uNest(65, arr), 1); s != "" || err == nil || err.Error() != "jcs: nesting too deep" {
			t.Fatalf("65 deep (arr=%v): %q %v", arr, s, err)
		}
	}
	if s, err := agentcardISO(8640000000000001); s != "" || err == nil || err.Error() != "Invalid time value" {
		t.Fatalf("%q %v", s, err)
	}
	if s, err := agentcardISO(math.NaN()); s != "" || err == nil {
		t.Fatalf("%q %v", s, err)
	}
}

func TestAgentcardKill2JCSLoneSurrogates(t *testing.T) {
	if _, err := AgentCardJCS(map[string]any{"\xed\xa0\x80": 1.0}); err == nil || err.Error() != "jcs: lone surrogate in key" {
		t.Fatalf("key: %v", err)
	}
	if _, err := AgentCardJCS("\xed\xa0\x80"); err == nil || err.Error() != "jcs: lone surrogate in string" {
		t.Fatalf("string: %v", err)
	}
}

func TestAgentcardKill2ValidateOptionalMembers(t *testing.T) {
	if p := AgentCardValidate1(n4uCard()); len(p) != 0 {
		t.Fatalf("valid card: %v", p)
	}
	mut := map[string]func(c map[string]any){
		"$.supportedInterfaces[0].tenant: must be a string": func(c map[string]any) {
			c["supportedInterfaces"].([]any)[0].(map[string]any)["tenant"] = 1.0
		},
		"$.capabilities.streaming: must be a boolean": func(c map[string]any) {
			c["capabilities"].(map[string]any)["streaming"] = "yes"
		},
		"$.capabilities.pushNotifications: must be a boolean": func(c map[string]any) {
			c["capabilities"].(map[string]any)["pushNotifications"] = "yes"
		},
		"$.capabilities.extendedAgentCard: must be a boolean": func(c map[string]any) {
			c["capabilities"].(map[string]any)["extendedAgentCard"] = 1.0
		},
		"$.signatures[0].header: must be an object": func(c map[string]any) {
			c["signatures"] = []any{map[string]any{"protected": "p", "signature": "s", "header": "x"}}
		},
	}
	for want, f := range mut {
		c := n4uCard()
		f(c)
		if p := AgentCardValidate1(c); len(p) != 1 || p[0] != want {
			t.Errorf("%s: got %v", want, p)
		}
	}
	c := n4uCard()
	c["supportedInterfaces"].([]any)[0].(map[string]any)["tenant"] = "t"
	c["capabilities"] = map[string]any{"streaming": true, "pushNotifications": false, "extendedAgentCard": true}
	c["signatures"] = []any{map[string]any{"protected": "p", "signature": "s", "header": map[string]any{}}}
	if p := AgentCardValidate1(c); len(p) != 0 {
		t.Fatalf("well-typed optional members: %v", p)
	}
}

func TestAgentcardKill2DeadKeyRefusesEverySignature(t *testing.T) {
	key := agentcardKillKey()
	payload := []byte(`{"a":1}`)
	sig, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, nil, false, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	h, why, err := agentcardVerifyDetached(payload, sig, &agentcardKey{dead: true})
	if h != nil || err != nil || why != "Key must be one of type KeyObject, CryptoKey or Uint8Array" {
		t.Fatalf("%v %q %v", h, why, err)
	}
}

func TestAgentcardKill2PassportRefIsTheFirstSignaturesHeader(t *testing.T) {
	key := agentcardKillKey()
	card := map[string]any{"name": "n"}
	payload, err := agentcardSigningBytes(card)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(members []string) map[string]any {
		s, err := agentcardSignDetached(payload, key, AgentCardDefaultAlg, nil, false, members, false)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b, none := sign([]string{`"pca_passport":"A"`}), sign([]string{`"pca_passport":"B"`}), sign(nil)
	verify := func(sigs ...any) map[string]any {
		out, err := AgentCardVerify(map[string]any{"name": "n", "signatures": sigs}, map[string]any{"key": key})
		if err != nil || out["ok"] != true {
			t.Fatalf("%v %v", out, err)
		}
		return out
	}
	if out := verify(a, b); out["passportRef"] != "A" {
		t.Fatalf("the first commitment wins: %v", out)
	}
	if out := verify(none, b); out["passportRef"] != "B" {
		t.Fatalf("a signature without a commitment does not block a later one: %v", out)
	}
	if out := verify(none); out["passportRef"] != nil {
		t.Fatalf("no commitment, no passportRef: %v", out)
	} else if _, has := out["passportRef"]; has {
		t.Fatalf("no commitment, no passportRef member: %v", out)
	}
}

func TestAgentcardKill2StatementNeedsEveryMember(t *testing.T) {
	full := func() map[string]any {
		return map[string]any{"issuer": "i", "subject": "s", "attests": map[string]any{"k": "v"}, "validFrom": "2020-01-01T00:00:00Z"}
	}
	if b, err := agentcardStatementBytes(full()); err != nil || len(b) == 0 {
		t.Fatalf("%q %v", b, err)
	}
	for _, k := range []string{"issuer", "subject", "attests", "validFrom"} {
		st := full()
		delete(st, k)
		if b, err := agentcardStatementBytes(st); b != nil || err == nil || err.Error() != "canonicalize: unsupported type undefined" {
			t.Fatalf("%s missing: %q %v", k, b, err)
		}
	}
}

func TestAgentcardKill2FactsIssueAgentIdSource(t *testing.T) {
	if _, err := AgentFactsIssue(nil, map[string]any{}); err == nil || err.Error() != "Cannot read properties of null (reading 'id')" {
		t.Fatalf("nil passport: %v", err)
	}
	if _, err := AgentFactsIssue("not-an-object", map[string]any{}); err == nil || err.Error() != "canonicalize: unsupported type undefined" {
		t.Fatalf("non-object passport: %v", err)
	}
}

func TestAgentcardKill2FactsVerifyBase(t *testing.T) {
	if _, err := AgentFactsVerify(nil, map[string]any{}); err == nil || err.Error() != "Cannot read properties of null (reading 'selfAsserted')" {
		t.Fatalf("nil facts: %v", err)
	}
	out, err := AgentFactsVerify(map[string]any{"attestations": "x"}, map[string]any{})
	if err != nil || out["ok"] != false || out["reason"] != "agent facts has no attestations array" {
		t.Fatalf("%v %v", out, err)
	}
	if _, has := out["agentId"]; has {
		t.Fatalf("a document without an id reports no agentId: %v", out)
	}
	out, err = AgentFactsVerify(map[string]any{"id": "a", "attestations": "x"}, map[string]any{})
	if err != nil || out["agentId"] != "a" {
		t.Fatalf("%v %v", out, err)
	}
}

func TestAgentcardKill2HandlerPaths(t *testing.T) {
	h, err := AgentCardHandler(map[string]any{"a": 1.0}, "/")
	if err != nil {
		t.Fatal(err)
	}
	if h("") != nil || h("/") == nil || h("/x") != nil {
		t.Fatal("the root path is kept: only the empty path is a different path")
	}
	h, err = AgentCardHandler(map[string]any{"a": 1.0}, "/x/")
	if err != nil {
		t.Fatal(err)
	}
	if h("/x") == nil || h("/x/") == nil || h("/x//") != nil || h("/x?q=1") == nil {
		t.Fatal("one trailing slash and the query are dropped")
	}
	if h, err := AgentFactsHandler(make(chan int)); h != nil || err == nil {
		t.Fatalf("an unserializable value is refused: %v %v", h != nil, err)
	}
	if h, err := AgentCardHandler([]any{map[string]any{"k": make(chan int)}}); h != nil || err == nil {
		t.Fatalf("nested: %v %v", h != nil, err)
	}
}

func TestAgentcardKill2Pct(t *testing.T) {
	if got := agentcardPct("a b!~\x7f\x80"); got != "a%20b!~%7F%80" {
		t.Fatalf("%q", got)
	}
	if got := agentcardPct("\x00\x1f \xc3\xa9"); got != "%00%1F%20%C3%A9" {
		t.Fatalf("%q", got)
	}
	if got := agentcardPct("\"#<>?`{}/:;=@[\\]^|"); got != "%22%23%3C%3E%3F%60%7B%7D%2F%3A%3B%3D%40%5B%5C%5D%5E%7C" {
		t.Fatalf("%q", got)
	}
	if got := agentcardPct("!$&'()*+,-.%_"); got != "!$&'()*+,-.%_" {
		t.Fatalf("%q", got)
	}
	if got := agentcardPct(""); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestAgentcardKill2WellKnownURL(t *testing.T) {
	p := AgentCardWellKnownPath
	cases := []struct{ in, want string }{
		{"https://u:p@h/x", "https://u:p@h" + p},
		{"https://u@h/x", "https://u@h" + p},
		{"https://:p@h/x", "https://:p@h" + p},
		{"https://@h/x", "https://h" + p},
		{"https://:@h/x", "https://h" + p},
		{"https://u:p:q@h/x", "https://u:p%3Aq@h" + p},
		{"https://h/a@b", "https://h" + p},
		{"https://h", "https://h" + p},
		{"foo://h/a@b", "foo://h" + p},
		{"foo://u:p@h/x", "foo://u:p@h" + p},
		{"foo://u@h", "foo://u@h" + p},
		{"foo:///u@h", "foo://" + p},
		{"foo://?x@h", "foo://" + p},
		{"file:///x", "file://" + p},
		{"foo:/p", "foo:" + p},
	}
	for _, c := range cases {
		if got, ok := agentcardWellKnownURL(c.in, p); !ok || got != c.want {
			t.Errorf("%q: got (%q,%v) want %q", c.in, got, ok, c.want)
		}
	}
	for _, in := range []any{"mailto:x", "nope", 5, nil} {
		if got, ok := agentcardWellKnownURL(in, p); ok || got != "" {
			t.Errorf("%v: got (%q,%v) want refusal", in, got, ok)
		}
	}
	if !strings.HasPrefix(AgentCardWellKnownPath, "/") {
		t.Fatal("the well-known path is absolute")
	}
}
