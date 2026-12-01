package pca

import (
	"net/http"
	"testing"
)

func TestP2xPcaRequestFromHTTPBody(t *testing.T) {
	r, err := http.NewRequest("POST", "http://x.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Pca-Action", "v")
	req := PcaRequestFromHTTP(r, []byte(`{"a":1}`))
	if s, _ := req.Body.(string); s != `{"a":1}` || req.Headers["Pca-Action"][0] != "v" {
		t.Fatalf("%#v", req)
	}
	if req = PcaRequestFromHTTP(r, nil); req.Body != nil {
		t.Fatalf("a nil body stays nil: %#v", req.Body)
	}
	req = PcaRequestFromHTTP(r, []byte{})
	if s, isS := req.Body.(string); !isS || s != "" {
		t.Fatalf("an empty non-nil body is the empty string: %#v", req.Body)
	}
}

func TestP2xPcaRequestHeaderLookup(t *testing.T) {
	if v, ok := (PcaRequest{Headers: map[string][]string{"X-Other": {"v"}}}).header("PCA-Action"); ok || v != "" {
		t.Fatalf("a different header must not match: %q %v", v, ok)
	}
	if v, ok := (PcaRequest{Headers: map[string][]string{"pca-action": {}}}).header("PCA-Action"); ok || v != "" {
		t.Fatalf("a header with no values is absent: %q %v", v, ok)
	}
	if v, ok := (PcaRequest{Headers: map[string][]string{"pca-ACTION": {"one", "two"}}}).header("PCA-Action"); !ok || v != "one" {
		t.Fatalf("%q %v", v, ok)
	}
}
