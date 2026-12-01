package pca

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type n1xFetchNext struct{}

func (n1xFetchNext) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }

// fetch.go fetchCheck: authorize mode needs an Operation; SignatureOnly opts out of that need.
func TestN1xFetchCheckOperationRequirement(t *testing.T) {
	op := func(*http.Request, []byte) (*Operation, error) { return nil, nil }
	cases := []struct {
		name string
		opts RequirePCAOptions
		ok   bool
	}{
		{"no audience", RequirePCAOptions{SignatureOnly: true}, false},
		{"neither authorize nor signature-only", RequirePCAOptions{Audience: "a"}, false},
		{"authorize without operation", RequirePCAOptions{Audience: "a", Authorize: &AuthorizeOptions{}}, false},
		{"authorize with operation", RequirePCAOptions{Audience: "a", Authorize: &AuthorizeOptions{Operation: op}}, true},
		{"signature only", RequirePCAOptions{Audience: "a", SignatureOnly: true}, true},
		{"signature only with an empty authorize", RequirePCAOptions{Audience: "a", SignatureOnly: true, Authorize: &AuthorizeOptions{}}, true},
	}
	for _, c := range cases {
		if err := fetchCheck(c.opts); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// fetch.go WithPCARoundTripper: a given transport is kept; nil means the default transport.
func TestN1xWithPCARoundTripperKeepsNext(t *testing.T) {
	given := n1xFetchNext{}
	rt, err := WithPCARoundTripper(fetchTestOpts("null"), given)
	if err != nil {
		t.Fatal(err)
	}
	if gt, ok := rt.(*guardedTransport); !ok || gt.next != http.RoundTripper(given) {
		t.Fatalf("the given transport was replaced: %#v", rt)
	}
	rt, err = WithPCARoundTripper(fetchTestOpts("null"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if gt, ok := rt.(*guardedTransport); !ok || gt.next != http.DefaultTransport {
		t.Fatalf("a nil transport is not the default: %#v", rt)
	}
}

// fetch.go fetchGuard: the refusal's error text is the refusal's description, not its short code.
func TestN1xFetchRefusalCarriesDescription(t *testing.T) {
	rt, err := WithPCARoundTripper(fetchTestOpts("null"), fetchKillNever{t})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(httptest.NewRequest("POST", "http://localhost/refunds", strings.NewReader("")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	text, _ := body["error"].(string)
	verdict, _ := body["verdict"].(map[string]any)
	reasons, _ := verdict["reasons"].([]any)
	if text == "" || text == "invalid_request" || text == "forbidden" || len(reasons) != 1 || reasons[0] != text {
		t.Fatalf("%s", raw)
	}
}
