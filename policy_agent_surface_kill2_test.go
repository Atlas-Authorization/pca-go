package pca

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const n3xFreshTok = `{"revocation_epoch":1,"policy_revision":2,"ledger_tree_size":3,"budget_version":4}`

func TestN3xStoreErrorKeepsACustomMessage(t *testing.T) {
	if e := NewStoreError("boom"); e.Message != "boom" || e.Code != "store_error" {
		t.Fatalf("%+v", e)
	}
}

func TestN3xGrantClientIgnoresANonIntegerCounter(t *testing.T) {
	c := NewGrantClient(GrantClientOptions{})
	c.fold(`{"revocation_epoch":1.5,"policy_revision":2,"ledger_tree_size":3,"budget_version":4}`)
	if c.FreshAt() != nil {
		t.Fatal("a token with a non-integer counter must be ignored")
	}
	c.fold(`{"revocation_epoch":1,"policy_revision":"2","ledger_tree_size":3,"budget_version":4}`)
	if c.FreshAt() != nil {
		t.Fatal("a token with a non-number counter must be ignored")
	}
	c.fold(n3xFreshTok)
	if c.FreshAt() == nil {
		t.Fatal("a valid token is kept")
	}
}

func TestN3xGrantClientSendsTheFreshestTokenItHasSeen(t *testing.T) {
	var got []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("pca-fresh-at"))
		w.Header().Set("pca-fresh-at", n3xFreshTok)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer s.Close()
	c := NewGrantClient(GrantClientOptions{BaseURL: s.URL})
	for i := 0; i < 2; i++ {
		if _, err := c.List(nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || got[0] != "" || !strings.Contains(got[1], `"revocation_epoch":1`) || !strings.Contains(got[1], `"budget_version":4`) {
		t.Fatalf("%q", got)
	}
}

type n3xRT func(*http.Request) (*http.Response, error)

func (f n3xRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type n3xBody struct {
	io.Reader
	closed *int32
}

func (b n3xBody) Close() error { atomic.AddInt32(b.closed, 1); return nil }

func n3xClient(body string, closed *int32) *GrantClient {
	rt := n3xRT(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: n3xBody{strings.NewReader(body), closed}, Request: r}, nil
	})
	return NewGrantClient(GrantClientOptions{BaseURL: "http://grants.invalid", HTTP: &http.Client{Transport: rt}})
}

func TestN3xGrantClientClosesTheResponseBody(t *testing.T) {
	var closed int32
	if _, err := n3xClient(`{}`, &closed).List(nil); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&closed) != 1 {
		t.Fatalf("body closed %d times", closed)
	}
}

func TestN3xGrantClientReadsUpToFourMiB(t *testing.T) {
	var closed int32
	big := `{"k":"` + strings.Repeat("a", 3<<20) + `"}` // over 2 MiB, under the 4 MiB cap
	m, err := n3xClient(big, &closed).List(nil)
	if err != nil || len(m["k"].(string)) != 3<<20 {
		t.Fatalf("a 3 MiB answer must be read whole: %v", err)
	}
}
