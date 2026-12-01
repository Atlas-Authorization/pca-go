package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestM1xConnInfoOfEmptyAuthority(t *testing.T) {
	got, err := connInfoOf("custom:///p")
	if err != nil || got.hostname != "" || got.protocol != "custom:" {
		t.Fatalf("an authority that ends at its first character is empty: %+v %v", got, err)
	}
}

func TestM1xExchangeCodeWithoutAFetchIsATransportError(t *testing.T) {
	_, err := ExchangeCode(TokenExchangeArgs{ProviderID: "acme", Code: "c", Registry: lane1ConnRegistry(t)})
	if err == nil || !strings.Contains(err.Error(), "token transport error: fetchImpl is not a function") {
		t.Fatalf("got %v", err)
	}
}

func TestM1xExchangeCodeSendsUndefinedForAbsentClientAndRedirect(t *testing.T) {
	var body string
	fetch := func(endpoint string, opts map[string]any) (*ConnectResponse, error) {
		body, _ = opts["body"].(string)
		return nil, errors.New("stop")
	}
	_, _ = ExchangeCode(TokenExchangeArgs{ProviderID: "acme", Code: "c", Registry: lane1ConnRegistry(t), Fetch: fetch})
	if !strings.Contains(body, "redirect_uri=undefined") || !strings.Contains(body, "client_id=undefined") {
		t.Fatalf("body %q", body)
	}
}
