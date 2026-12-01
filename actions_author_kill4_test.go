package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestP7xAuShorthandMoreOptionErrors(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"array(string, min=x)", "array min must be an integer, got 'x'"},
		{"id:acct(x)", "'id:acct' takes no arguments"},
	} {
		p, err := ActionParseParamShorthand(c.src)
		if p != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v %v", c.src, p, err)
		}
	}
}

func TestP7xAuIntArgUnsetIsZero(t *testing.T) {
	n, has, err := auIntArg("", false, "w")
	if n != 0 || has || err != nil {
		t.Fatalf("got %d %v %v", n, has, err)
	}
}

func TestP7xAuParamConstructorsRefuseWhatTheShorthandRefuses(t *testing.T) {
	huge := 1 << 60
	if p, err := ActionPCount(&huge, nil); err == nil || p != nil {
		t.Errorf("count: %v %v", p, err)
	}
	if p, err := ActionPMoney(5, nil, nil); p != nil || err == nil || err.Error() != "money needs a currency: money(USD) or money(@currency_param)" {
		t.Errorf("money without a currency: %v %v", p, err)
	}
	if p, err := ActionPMoney("", nil, nil); err == nil || p != nil {
		t.Errorf("money with an empty currency: %v %v", p, err)
	}
	if p, err := ActionPArray("bad", nil, nil); err == nil || p != nil {
		t.Errorf("array of a bad item type: %v %v", p, err)
	}
}

func p7xLoadMessages(t *testing.T) []string {
	t.Helper()
	res := ActionLoadValue(map[string]any{"ns": "acme", "actions": []any{map[string]any{"verb": "acme.send"}}})
	errs, _ := res["errors"].([]any)
	var out []string
	for _, e := range errs {
		out = append(out, e.(map[string]any)["message"].(string))
	}
	return out
}

func TestP7xLoadValueReportsAnEntryThatPanics(t *testing.T) {
	oldE, oldV := auExpandFn, auValidateDefFn
	defer func() { auExpandFn, auValidateDefFn = oldE, oldV }()
	auExpandFn = func(any, any) (*ActionExpansion, error) { return &ActionExpansion{Def: map[string]any{"verb": "acme.send"}}, nil }
	auValidateDefFn = func(any) string { panic("boom") }
	if got := p7xLoadMessages(t); len(got) != 1 || got[0] != "malformed action: boom" {
		t.Fatalf("got %v", got)
	}
}

func TestP7xLoadValueReportsAPlainExpandError(t *testing.T) {
	oldE := auExpandFn
	defer func() { auExpandFn = oldE }()
	auExpandFn = func(any, any) (*ActionExpansion, error) { return nil, errors.New("plain") }
	if got := p7xLoadMessages(t); len(got) != 1 || got[0] != "malformed action: plain" {
		t.Fatalf("got %v", got)
	}
	auExpandFn = func(any, any) (*ActionExpansion, error) { return nil, auErr("bad_action", "coded") }
	if got := p7xLoadMessages(t); len(got) != 1 || got[0] != "coded" {
		t.Fatalf("a coded error is reported by its message alone: %v", got)
	}
}
