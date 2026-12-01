package pca

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func p6xTok(rev, pol, tree, bud int, extra string) string {
	s := `{"revocation_epoch":` + itoaL4b(rev) + `,"policy_revision":` + itoaL4b(pol) + `,"ledger_tree_size":` + itoaL4b(tree) + `,"budget_version":` + itoaL4b(bud)
	if extra != "" {
		s += "," + extra
	}
	return s + "}"
}

func p6xClient(status int, body io.Reader, hdr http.Header, seen func(*http.Request)) *GrantClient {
	rt := n3xRT(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			seen(r)
		}
		return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(body), Request: r}, nil
	})
	return NewGrantClient(GrantClientOptions{BaseURL: "http://grants.invalid", HTTP: &http.Client{Transport: rt}})
}

func TestP6xGrantClientTreatsStatus199AsAnError(t *testing.T) {
	var ge *GrantApiError
	_, err := p6xClient(199, strings.NewReader(`{}`), http.Header{}, nil).Inspect("g")
	if !errors.As(err, &ge) || ge.Status != 199 {
		t.Fatalf("a status below 200 is an error: %v", err)
	}
	if _, err := p6xClient(200, strings.NewReader(`{}`), http.Header{}, nil).Inspect("g"); err != nil {
		t.Fatalf("200: %v", err)
	}
}

type p6xFailingReader struct{}

func (p6xFailingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestP6xGrantClientReportsABodyReadFailure(t *testing.T) {
	body := io.MultiReader(strings.NewReader(`{"k":1}`), p6xFailingReader{})
	m, err := p6xClient(200, body, http.Header{}, nil).Inspect("g")
	if err == nil || err.Error() != "connection reset" || m != nil {
		t.Fatalf("a body that fails mid-read is an error, not a partial answer: %v %v", m, err)
	}
}

func TestP6xGrantClientFoldIsMonotone(t *testing.T) {
	c := NewGrantClient(GrantClientOptions{})
	rev := func() float64 { return jsF(c.FreshAt()["revocation_epoch"]) }
	c.fold(p6xTok(5, 5, 5, 5, ""))
	c.fold(p6xTok(4, 5, 5, 5, ""))
	if rev() != 5 {
		t.Fatalf("an older token must not replace a fresher one: %v", rev())
	}
	c.fold(p6xTok(9, 4, 5, 5, ""))
	if rev() != 5 {
		t.Fatalf("a token behind on any counter is not newer: %v", rev())
	}
	c.fold(p6xTok(6, 5, 5, 5, ""))
	if rev() != 6 {
		t.Fatalf("a token ahead on one counter and level on the rest is adopted: %v", rev())
	}
	c.fold(p6xTok(6, 5, 5, 5, ""))
	if rev() != 6 {
		t.Fatalf("an equal token is harmless: %v", rev())
	}
}

func TestP6xGrantClientIgnoresAnUnsignedTokenWhenASignerIsPinned(t *testing.T) {
	c := NewGrantClient(GrantClientOptions{FreshSigner: "pinned-signer"})
	c.fold(p6xTok(1, 2, 3, 4, ""))
	if c.FreshAt() != nil {
		t.Fatal("a token that does not verify under the pinned signer is ignored")
	}
}

func TestP6xGrantClientOmitsAFreshHeaderItCannotCanonicalize(t *testing.T) {
	hdr := http.Header{"Pca-Fresh-At": {p6xTok(1, 2, 3, 4, `"x":1e300`)}}
	var present []bool
	c := p6xClient(200, strings.NewReader(`{}`), hdr, func(r *http.Request) {
		_, has := r.Header["Pca-Fresh-At"]
		present = append(present, has)
	})
	for i := 0; i < 2; i++ {
		if _, err := c.List(nil); err != nil {
			t.Fatal(err)
		}
	}
	if c.FreshAt() == nil {
		t.Fatal("fixture: the token must have been folded")
	}
	if len(present) != 2 || present[0] || present[1] {
		t.Fatalf("no pca-fresh-at header may be sent when the token has no canonical form: %v", present)
	}
}
