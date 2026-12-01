package pca

import "testing"

func TestK2xGnapResolveHolderFailureCarriesNoHolder(t *testing.T) {
	if h, err := GnapResolveHolder(nil); err == nil || h != "" {
		t.Errorf("null request: %q %v", h, err)
	}
	if h, err := GnapResolveHolder(map[string]any{}, "not a key"); err == nil || h != "" {
		t.Errorf("bad override: %q %v", h, err)
	}
}

func TestK2xGnapGrantRequestWithoutAccessIsRefused(t *testing.T) {
	holder := B64u(make([]byte, 32))
	res, err := GnapGrantRequestToCapability(map[string]any{}, GnapGrantOptions{HasHolder: true, Holder: holder})
	if err == nil || res != nil || err.Error() != "grant request must carry access_token.access (single-token request)" {
		t.Fatalf("got %v %v", res, err)
	}
}

func TestK2xGnapJoseRefusesAnEmptyCritList(t *testing.T) {
	if gnapJoseAccepts(map[string]any{"alg": "EdDSA", "crit": []any{}}) {
		t.Fatal("an empty crit list is malformed")
	}
}
