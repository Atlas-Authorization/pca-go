package pca

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func p5cNoop(w http.ResponseWriter, r *http.Request) { l4cReply(w, 200, `{}`) }

// p5cFixed makes the client's transport answer every request with one canned reply.
func p5cFixed(status int, body string) func(*CibaClientConfig) {
	return func(c *CibaClientConfig) {
		c.HTTPClient = &http.Client{Transport: l4cRT(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		})}
	}
}

func TestP5xCibaAcceptsAReplyBetweenHalfAndOneMebibyte(t *testing.T) {
	body := `{"auth_req_id":"a","expires_in":60,"pad":"` + strings.Repeat("x", 700000) + `"}`
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) { l4cReply(w, 200, body) }, nil)
	if f, err := l4cInit(cl, nil); err != nil || f.AuthReqID != "a" {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestP5xCibaDefaultClockIsWallTime(t *testing.T) {
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		l4cReply(w, 200, `{"auth_req_id":"a","expires_in":60}`)
	}, func(c *CibaClientConfig) { c.Now = nil })
	before := time.Now().UnixMilli()
	f, err := l4cInit(cl, nil)
	after := time.Now().UnixMilli()
	if err != nil || f.StartedAt < before || f.StartedAt > after {
		t.Fatalf("started at %d, want within [%d, %d]: %v", f.StartedAt, before, after, err)
	}
}

func TestP5xCibaSmallestPositiveIntegersAreAccepted(t *testing.T) {
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		l4cReply(w, 200, `{"auth_req_id":"a","expires_in":1,"interval":1}`)
	}, nil)
	if f, err := l4cInit(cl, nil); err != nil || f.ExpiresInSec != 1 || f.IntervalSec != 1 {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestP5xCibaSendsTheBindingMessage(t *testing.T) {
	var got string
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm.Get("binding_message")
		l4cReply(w, 200, `{"auth_req_id":"a","expires_in":60}`)
	}, nil)
	f, err := l4cInit(cl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got == "" || got != f.Request.BindingMessage {
		t.Fatalf("sent %q, want %q", got, f.Request.BindingMessage)
	}
}

func TestP5xCibaStatusBoundaries(t *testing.T) {
	const tokens = `{"access_token":"at","token_type":"Bearer"}`
	const started = `{"auth_req_id":"a","expires_in":60}`
	cl := l4cCiba(t, p5cNoop, p5cFixed(199, started))
	_, err := l4cInit(cl, nil)
	if pe := l4cWantProv(t, "initiate 199", err, "invalid_response", false); pe.Status != 199 {
		t.Fatalf("status %d", pe.Status)
	}
	for _, st := range []int{199, 300} {
		cl = l4cCiba(t, p5cNoop, p5cFixed(st, tokens))
		r, err := cl.Poller(l4cFlow(1)).Poll(context.Background())
		l4cWantProv(t, "poll", err, "invalid_response", false)
		if r.Status != "" || r.Tokens != nil {
			t.Fatalf("status %d settled as %+v", st, r)
		}
	}
	cl = l4cCiba(t, p5cNoop, p5cFixed(499, `{"error":"authorization_pending"}`))
	if r, err := cl.Poller(l4cFlow(1)).Poll(context.Background()); err != nil || r.Status != "pending" {
		t.Fatalf("499 is the provider's answer, not a server error: %+v %v", r, err)
	}
}

func TestP5xCibaSleepsExactlyTheWaitThatRemains(t *testing.T) {
	for _, c := range []struct {
		startedAt int64
		want      []time.Duration
	}{{0, nil}, {1, []time.Duration{time.Millisecond}}} {
		var sleeps []time.Duration
		cl := l4cCiba(t, p5cNoop, func(cfg *CibaClientConfig) {
			p5cFixed(200, `{"access_token":"at","token_type":"Bearer"}`)(cfg)
			cfg.Sleep = func(ctx context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }
		})
		flow := l4cFlow(1) // the clock stands at 1000 and the interval is 1000 ms
		flow.StartedAt = c.startedAt
		if r, err := cl.Poller(flow).Poll(context.Background()); err != nil || r.Status != "approved" {
			t.Fatalf("%+v %v", r, err)
		}
		if len(sleeps) != len(c.want) || (len(c.want) == 1 && sleeps[0] != c.want[0]) {
			t.Fatalf("started at %d: sleeps %v, want %v", c.startedAt, sleeps, c.want)
		}
	}
}

func TestP5xCibaDefaultSleepWaitsOnATimer(t *testing.T) {
	cl := l4cCiba(t, p5cNoop, func(cfg *CibaClientConfig) {
		p5cFixed(200, `{"access_token":"at","token_type":"Bearer"}`)(cfg)
		cfg.Sleep = nil
	})
	flow := l4cFlow(1)
	flow.StartedAt = 30 // 30 ms left on the interval
	l4cWithin(t, "poll", func() {
		if r, err := cl.Poller(flow).Poll(context.Background()); err != nil || r.Status != "approved" {
			t.Errorf("%+v %v", r, err)
		}
	})
}

func TestP5xCibaSettledDuringTheSleepWinsWithoutARequest(t *testing.T) {
	var hits int32
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		l4cReply(w, 200, `{"access_token":"at","token_type":"Bearer"}`)
	}, func(c *CibaClientConfig) {
		c.Sleep = func(ctx context.Context, d time.Duration) error {
			once.Do(func() { close(entered) })
			<-release
			return nil
		}
	})
	flow := l4cFlow(5)
	flow.StartedAt = 1000
	p := cl.Poller(flow)
	res := make(chan CibaPollResult, 1)
	go func() {
		r, _ := p.doPoll(context.Background())
		res <- r
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the poll never went to sleep")
	}
	p.settle(CibaPollResult{Status: "denied", Error: "access_denied"})
	close(release)
	select {
	case r := <-res:
		if r.Status != "denied" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the poll did not finish")
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("%d requests after the flow settled", n)
	}
}

func TestP5xCibaCancelledContextNeverReachesTheTransport(t *testing.T) {
	var calls int32
	cl := l4cCiba(t, p5cNoop, func(c *CibaClientConfig) {
		c.HTTPClient = &http.Client{Transport: l4cRT(func(*http.Request) (*http.Response, error) {
			atomic.AddInt32(&calls, 1)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"auth_req_id":"a","expires_in":60}`)), Header: http.Header{}}, nil
		})}
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	hint := "u@example.com"
	_, err := cl.Initiate(ctx, l4cStep(), CibaInitiateOptions{CibaRequestOptions: CibaRequestOptions{LoginHint: &hint}})
	if !errors.Is(err, errCibaAborted) || atomic.LoadInt32(&calls) != 0 {
		t.Fatalf("%v, %d transport calls", err, atomic.LoadInt32(&calls))
	}
}
