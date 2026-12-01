package pca

import (
	"strings"
	"testing"
)

func TestM4xBindingMessageSurfacesACanonicalizeFailure(t *testing.T) {
	msg, err := NetworkTokenBindingMessage(map[string]any{"provider": make(chan int)})
	if err == nil || !strings.Contains(err.Error(), "unsupported type") || msg != nil {
		t.Fatalf("%q %v", msg, err)
	}
}

func TestM4xChargeWithNetworkTokenOfNoMandateSurfacesTheReadError(t *testing.T) {
	_, err := ChargeWithNetworkToken(map[string]any{"token_ref": "tok_abcdefgh"}, nil, map[string]any{}, nil)
	if err == nil || !strings.Contains(err.Error(), "Cannot read properties of null (reading 'grant')") {
		t.Fatalf("%v", err)
	}
}
