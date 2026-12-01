package pca

import (
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type l4bGrantReq struct {
	method, uri, body, ctype string
}

// l4bGrantServer answers every request with the given status and body and records what it received.
func l4bGrantServer(t *testing.T, status int, body string) (*GrantClient, *[]l4bGrantReq) {
	t.Helper()
	var seen []l4bGrantReq
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, l4bGrantReq{r.Method, r.RequestURI, string(b), r.Header.Get("Content-Type")})
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return NewGrantClient(GrantClientOptions{BaseURL: s.URL + "/"}), &seen
}

func TestL4bGrantClientDefaultTimeout(t *testing.T) {
	if got := NewGrantClient(GrantClientOptions{}).o.HTTP.Timeout; got != 30*time.Second {
		t.Fatalf("timeout %v", got)
	}
}

func TestL4bGrantClientRequestShapes(t *testing.T) {
	c, seen := l4bGrantServer(t, 200, `{}`)
	if _, err := c.List(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(map[string]string{"limit": "5"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DenyNeeds("n1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Revoke("g1", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Revoke("g1", "agent", "sig1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApproveNeeds("n1", []any{"a"}, "s", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApproveNeeds("n1", []any{"a"}, "s", "ref1"); err != nil {
		t.Fatal(err)
	}
	want := []l4bGrantReq{
		{"GET", GrantsPath, "", "application/json"},
		{"GET", GrantsPath + "?limit=5", "", "application/json"},
		{"POST", NeedsPath + "/n1/deny", "", "application/json"},
		{"DELETE", GrantsPath + "/g1?scope=grant", "", "application/json"},
		{"DELETE", GrantsPath + "/g1?scope=agent", `{"sig":"sig1"}`, "application/json"},
		{"POST", NeedsPath + "/n1/approve", `{"approved":["a"],"sig":"s"}`, "application/json"},
		{"POST", NeedsPath + "/n1/approve", `{"approved":["a"],"sig":"s","step_up_ref":"ref1"}`, "application/json"},
	}
	if len(*seen) != len(want) {
		t.Fatalf("requests: %v", *seen)
	}
	for i, w := range want {
		if (*seen)[i] != w {
			t.Errorf("request %d: got %+v, want %+v", i, (*seen)[i], w)
		}
	}
}

func TestL4bGrantClientStatusBoundaries(t *testing.T) {
	for status, wantErr := range map[int]bool{200: false, 299: false, 300: true, 500: true} {
		c, _ := l4bGrantServer(t, status, `{"k":1}`)
		_, err := c.Inspect("g")
		var ge *GrantApiError
		if wantErr != errors.As(err, &ge) {
			t.Errorf("status %d: err %v", status, err)
		}
		if wantErr && (ge.Status != status || ge.Code != "error" || ge.Message != "HTTP "+itoaL4b(status)) {
			t.Errorf("status %d: %+v", status, ge)
		}
	}
	c, _ := l4bGrantServer(t, 403, `{"error":"forbidden","message":"no"}`)
	var ge *GrantApiError
	if _, err := c.Inspect("g"); !errors.As(err, &ge) || ge.Code != "forbidden" || ge.Message != "no" {
		t.Errorf("coded refusal: %v", err)
	}
}

func itoaL4b(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func TestL4bGrantClientTransportFailureIsAnError(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	url := s.URL
	s.Close()
	if _, err := NewGrantClient(GrantClientOptions{BaseURL: url}).Inspect("g"); err == nil {
		t.Fatal("a refused connection must be an error")
	}
}

type l4bZeroReader struct{ reads int }

func (z *l4bZeroReader) Read(p []byte) (int, error) {
	z.reads++
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

type l4bFailReader struct{}

func (l4bFailReader) Read([]byte) (int, error) { return 0, errors.New("entropy failed") }

func TestL4bOprfRandomScalarGivesUpAfterEightZeroDraws(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	z := &l4bZeroReader{}
	rand.Reader = z
	if s, err := OprfRandomScalar(); err == nil || s != nil {
		t.Fatalf("a zero scalar must never be returned: %v %v", s, err)
	}
	if z.reads != 8 {
		t.Fatalf("drew %d times, want 8", z.reads)
	}
}

func TestL4bOprfRandomnessFailuresAreErrors(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	rand.Reader = l4bFailReader{}
	if s, err := OprfRandomScalar(); err == nil || s != nil {
		t.Fatalf("scalar: %v %v", s, err)
	}
	if sk, pk, err := OprfRandomKeyPair(); err == nil || sk != nil || pk != nil {
		t.Fatalf("key pair: %v %v %v", sk, pk, err)
	}
}

func TestL4bAnalyzerRepresentativesYieldsEveryCombination(t *testing.T) {
	pr := &AnlProbes{verbs: []any{"a", "b"}, resources: []any{"r"}, revClasses: []any{"reversible"}}
	n := 0
	AnalyzerRepresentatives(pr, func(*AnlRep) bool { n++; return false })
	if n != 2 {
		t.Fatalf("got %d representatives", n)
	}
	n = 0
	AnalyzerRepresentatives(pr, func(*AnlRep) bool { n++; return true })
	if n != 1 {
		t.Fatalf("yield stops the walk: %d", n)
	}
}

func TestL4bWalletCatLabel(t *testing.T) {
	d := WalletDim{Kind: "cat", Values: []WalletOmegaValue{{Kind: "x", Value: "red"}, {Kind: "x", Value: "blue"}}}
	for i, want := range []string{"red", "blue"} {
		if got, err := WalletCatLabel(d, i); err != nil || got != want {
			t.Errorf("value %d: %q %v", i, got, err)
		}
	}
	for _, c := range []struct {
		d WalletDim
		i int
	}{{d, -1}, {d, 2}, {WalletDim{Kind: "num", Values: d.Values}, 0}} {
		got, err := WalletCatLabel(c.d, c.i)
		if got != "" || err == nil || err.Error() != "catLabel: no such categorical value" {
			t.Errorf("%v %d: %q %v", c.d.Kind, c.i, got, err)
		}
	}
}
