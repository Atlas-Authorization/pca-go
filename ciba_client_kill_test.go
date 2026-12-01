package pca

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func l4cStep() map[string]any {
	return map[string]any{"verb": "pay", "resource": "acct", "tier": 3.0, "id": "s1", "goalCommit": "gc1"}
}

func l4cReply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func l4cCiba(t *testing.T, h http.HandlerFunc, mod func(*CibaClientConfig)) *CibaClient {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	cfg := CibaClientConfig{BackchannelAuthenticationEndpoint: srv.URL + "/bc", TokenEndpoint: srv.URL + "/tok", ClientID: "cid", ClientSecret: "s",
		AllowInsecureHTTP: true, Now: func() int64 { return 1000 }, Sleep: func(ctx context.Context, d time.Duration) error { return nil }}
	if mod != nil {
		mod(&cfg)
	}
	c, err := NewCibaClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func l4cInit(c *CibaClient, mod func(*CibaInitiateOptions)) (CibaFlow, error) {
	hint := "u@example.com"
	o := CibaInitiateOptions{CibaRequestOptions: CibaRequestOptions{LoginHint: &hint}}
	if mod != nil {
		mod(&o)
	}
	return c.Initiate(context.Background(), l4cStep(), o)
}

func l4cWantProv(t *testing.T, label string, err error, code string, retryable bool) *CibaProviderError {
	t.Helper()
	var pe *CibaProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("%s: want a provider error, got %v", label, err)
	}
	if pe.Code != code || pe.Retryable != retryable {
		t.Fatalf("%s: got %+v, want code %q retryable %v", label, pe, code, retryable)
	}
	return pe
}

func l4cWithin(t *testing.T, label string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: did not finish", label)
	}
}

func TestL4cCibaConfigValidation(t *testing.T) {
	good := CibaClientConfig{BackchannelAuthenticationEndpoint: "https://x/bc", TokenEndpoint: "https://x/t"}
	cases := map[string]func(*CibaClientConfig){
		"empty host":    func(c *CibaClientConfig) { c.BackchannelAuthenticationEndpoint = "https:///x" },
		"unparsable":    func(c *CibaClientConfig) { c.TokenEndpoint = "%zz" },
		"http token":    func(c *CibaClientConfig) { c.TokenEndpoint = "http://x/t" },
		"timeout":       func(c *CibaClientConfig) { c.Timeout = -1 },
	}
	if _, err := NewCibaClient(good); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	for name, mod := range cases {
		c := good
		mod(&c)
		if _, err := NewCibaClient(c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	c := good
	c.TokenEndpoint = "http://x/t"
	if _, err := NewCibaClient(c); err == nil || !strings.Contains(err.Error(), "TokenEndpoint must be an https:// URL") {
		t.Fatalf("token endpoint message: %v", err)
	}
	c = good
	c.Timeout = -1
	if _, err := NewCibaClient(c); err == nil || err.Error() != "ciba: Timeout must be positive" {
		t.Fatalf("timeout message: %v", err)
	}
}

func TestL4cCibaInitiateReplyHandling(t *testing.T) {
	type tc struct {
		status int
		body   string
		code   string // "" = success
		retry  bool
	}
	big := `{"auth_req_id":"a","expires_in":60,"pad":"` + strings.Repeat("x", 1500000) + `"}`
	cases := map[string]tc{
		"status 299 is success":     {299, `{"auth_req_id":"a","expires_in":60}`, "", false},
		"status 300 is an error":    {300, `{"error":"x"}`, "x", false},
		"error without a code":      {400, `{}`, "invalid_response", false},
		"not json":                  {200, `not json`, "invalid_response", true},
		"not an object":             {200, `[1]`, "invalid_response", false},
		"no auth_req_id":            {200, `{"expires_in":60}`, "invalid_response", false},
		"empty auth_req_id":         {200, `{"auth_req_id":"","expires_in":60}`, "invalid_response", false},
		"numeric auth_req_id":       {200, `{"auth_req_id":5,"expires_in":60}`, "invalid_response", false},
		"missing expires_in":        {200, `{"auth_req_id":"a"}`, "invalid_response", false},
		"string expires_in":         {200, `{"auth_req_id":"a","expires_in":"60"}`, "invalid_response", false},
		"fractional expires_in":     {200, `{"auth_req_id":"a","expires_in":1.5}`, "invalid_response", false},
		"zero expires_in":           {200, `{"auth_req_id":"a","expires_in":0}`, "invalid_response", false},
		"negative expires_in":       {200, `{"auth_req_id":"a","expires_in":-1}`, "invalid_response", false},
		"expires_in 2^53":           {200, `{"auth_req_id":"a","expires_in":9007199254740992}`, "invalid_response", false},
		"expires_in 2^53-1":         {200, `{"auth_req_id":"a","expires_in":9007199254740991}`, "", false},
		"zero interval":             {200, `{"auth_req_id":"a","expires_in":60,"interval":0}`, "invalid_response", false},
		"body past the 1 MiB limit": {200, big, "invalid_response", true},
	}
	for name, c := range cases {
		c := c
		cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept") != "application/json" {
				l4cReply(w, 400, `{"error":"bad_accept"}`)
				return
			}
			l4cReply(w, c.status, c.body)
		}, nil)
		_, err := l4cInit(cl, nil)
		if c.code == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		pe := l4cWantProv(t, name, err, c.code, c.retry)
		if name == "status 300 is an error" && pe.Status != 300 {
			t.Errorf("status %d", pe.Status)
		}
	}
}

func TestL4cCibaInitiateIntervalAndLimits(t *testing.T) {
	serve := func(body string) *CibaClient {
		return l4cCiba(t, func(w http.ResponseWriter, r *http.Request) { l4cReply(w, 200, body) }, nil)
	}
	f, err := l4cInit(serve(`{"auth_req_id":"a","expires_in":9007199254740991,"interval":7}`), nil)
	if err != nil || f.IntervalSec != 7 || f.ExpiresInSec != 9007199254740991 || f.AuthReqID != "a" || f.StartedAt != 1000 {
		t.Fatalf("%+v %v", f, err)
	}
	f, err = l4cInit(serve(`{"auth_req_id":"a","expires_in":60}`), nil)
	if err != nil || f.IntervalSec != 5 {
		t.Fatalf("default interval: %+v %v", f, err)
	}
}

func TestL4cCibaInitiateOptionRefusals(t *testing.T) {
	var hits int32
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		l4cReply(w, 200, `{"auth_req_id":"a","expires_in":60}`)
	}, nil)
	two := "x"
	cases := map[string]func(*CibaInitiateOptions){
		"no hint":      func(o *CibaInitiateOptions) { o.LoginHint = nil },
		"two hints":    func(o *CibaInitiateOptions) { o.IDTokenHint = &two },
		"bad delivery": func(o *CibaInitiateOptions) { o.Delivery = "push" },
		"bad expiry": func(o *CibaInitiateOptions) {
			neg := -1.0
			o.ExpiresInSec = &neg
		},
	}
	for name, mod := range cases {
		if _, err := l4cInit(cl, mod); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("a refused request must not reach the provider (%d hits)", n)
	}
}

func TestL4cCibaPingTokenHandling(t *testing.T) {
	var mu sync.Mutex
	var last url.Values
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		last = r.PostForm
		mu.Unlock()
		l4cReply(w, 200, `{"auth_req_id":"a","expires_in":60}`)
	}, nil)
	sent := func() (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		v, has := last["client_notification_token"]
		if !has {
			return "", false
		}
		return v[0], true
	}
	f, err := l4cInit(cl, nil)
	if err != nil || f.ClientNotificationToken != nil || f.Delivery != "poll" {
		t.Fatalf("poll: %+v %v", f, err)
	}
	if _, has := sent(); has {
		t.Fatal("a poll flow sends no notification token")
	}
	f, err = l4cInit(cl, func(o *CibaInitiateOptions) { o.Delivery = "ping" })
	if err != nil || f.ClientNotificationToken == nil || len(*f.ClientNotificationToken) < 22 {
		t.Fatalf("generated: %+v %v", f, err)
	}
	if got, has := sent(); !has || got != *f.ClientNotificationToken {
		t.Fatalf("the generated token is the one sent: %q", got)
	}
	own := "ABCDEFGHIJKLMNOPQRSTUV"
	f, err = l4cInit(cl, func(o *CibaInitiateOptions) { o.Delivery = "ping"; o.ClientNotificationToken = &own })
	if err != nil || f.ClientNotificationToken == nil || *f.ClientNotificationToken != own {
		t.Fatalf("own: %+v %v", f, err)
	}
	if got, has := sent(); !has || got != own {
		t.Fatalf("the given token is the one sent: %q", got)
	}
	for name, bad := range map[string]string{"short": strings.Repeat("a", 21), "long": strings.Repeat("a", 1025), "space": strings.Repeat("a", 21) + " ", "non-ascii": strings.Repeat("a", 21) + "é"} {
		bad := bad
		_, err := l4cInit(cl, func(o *CibaInitiateOptions) { o.Delivery = "ping"; o.ClientNotificationToken = &bad })
		if err == nil || !strings.Contains(err.Error(), "ClientNotificationToken must be 22..1024 printable characters") {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := strings.Repeat("a", 1024)
	if _, err := l4cInit(cl, func(o *CibaInitiateOptions) { o.Delivery = "ping"; o.ClientNotificationToken = &long }); err != nil {
		t.Fatalf("1024 characters are allowed: %v", err)
	}
}

type l4cRT func(*http.Request) (*http.Response, error)

func (f l4cRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestL4cCibaTransportFailureIsARetryableNetworkError(t *testing.T) {
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) { l4cReply(w, 200, `{}`) }, func(c *CibaClientConfig) {
		c.HTTPClient = &http.Client{Transport: l4cRT(func(*http.Request) (*http.Response, error) { return nil, errors.New("boom") })}
	})
	_, err := l4cInit(cl, nil)
	l4cWantProv(t, "initiate", err, "network_error", true)
}

func l4cFlow(intervalSec int64) CibaFlow {
	return CibaFlow{AuthReqID: "a", ExpiresInSec: 1000, IntervalSec: intervalSec, StartedAt: 0}
}

func TestL4cCibaNotifySkipsTheIntervalAndWakesASleepingPoll(t *testing.T) {
	approve := func(w http.ResponseWriter, r *http.Request) { l4cReply(w, 200, `{"access_token":"at","token_type":"Bearer"}`) }
	var mu sync.Mutex
	var sleeps []time.Duration
	rec := func(c *CibaClientConfig) {
		c.Sleep = func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			sleeps = append(sleeps, d)
			mu.Unlock()
			return nil
		}
	}
	cl := l4cCiba(t, approve, rec)
	flow := l4cFlow(5)
	flow.StartedAt = 1000
	if r, err := cl.Poller(flow).Poll(context.Background()); err != nil || r.Status != "approved" || len(sleeps) != 1 || sleeps[0] != 5*time.Second {
		t.Fatalf("without a ping the poll waits out the interval: %+v %v %v", r, err, sleeps)
	}
	sleeps = nil
	p := cl.Poller(flow)
	l4cWithin(t, "notify", func() { p.Notify(); p.Notify() }) // idle, and twice: no panic
	l4cWithin(t, "interval after notify", func() { _ = p.IntervalSec() })
	if r, err := p.Poll(context.Background()); err != nil || r.Status != "approved" || len(sleeps) != 0 {
		t.Fatalf("after a ping the poll goes out at once: %+v %v %v", r, err, sleeps)
	}

	entered := make(chan struct{}, 1)
	blocking := l4cCiba(t, approve, func(c *CibaClientConfig) {
		c.Sleep = func(ctx context.Context, d time.Duration) error {
			entered <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
	})
	p = blocking.Poller(flow)
	res := make(chan CibaPollResult, 1)
	go func() {
		r, _ := p.Poll(context.Background())
		res <- r
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the poll never went to sleep")
	}
	p.Notify()
	select {
	case r := <-res:
		if r.Status != "approved" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a ping must wake a sleeping poll")
	}
}

// l4cPollWaiters counts the goroutines parked in Poll waiting on another caller's request (Poll but not doPoll on the stack).
func l4cPollWaiters() int {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "CibaPoller).Poll(") && !strings.Contains(g, "doPoll") {
			n++
		}
	}
	return n
}

func TestL4cCibaConcurrentPollsShareOneRequest(t *testing.T) {
	var hits int32
	entered, release := make(chan struct{}, 4), make(chan struct{})
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		entered <- struct{}{}
		<-release
		l4cReply(w, 200, `{"access_token":"at","token_type":"Bearer"}`)
	}, nil)
	flow := l4cFlow(1)
	flow.StartedAt = 0
	p := cl.Poller(flow)
	type out struct {
		r   CibaPollResult
		err error
	}
	first, second := make(chan out, 1), make(chan out, 1)
	go func() { r, err := p.Poll(context.Background()); first <- out{r, err} }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first poll never reached the provider")
	}
	go func() { r, err := p.Poll(context.Background()); second <- out{r, err} }()
	l4cWithin(t, "second caller joins", func() {
		for l4cPollWaiters() == 0 {
			time.Sleep(time.Millisecond)
		}
	})
	close(release)
	for i, ch := range []chan out{first, second} {
		select {
		case o := <-ch:
			if o.err != nil || o.r.Status != "approved" {
				t.Fatalf("caller %d: %+v %v", i, o.r, o.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("caller %d did not finish", i)
		}
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Fatalf("one request for both callers, got %d", n)
	}
}

func TestL4cCibaFailuresBackOffExponentiallyAndCap(t *testing.T) {
	var mu sync.Mutex
	var sleeps []time.Duration
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) { l4cReply(w, 500, `{"error":"x"}`) }, func(c *CibaClientConfig) {
		c.Sleep = func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			sleeps = append(sleeps, d)
			mu.Unlock()
			return nil
		}
	})
	p := cl.Poller(l4cFlow(1)) // the interval is 1000 ms and the clock stands at 1000: the first poll goes out at once
	for i := 0; i < 8; i++ {
		_, err := p.Poll(context.Background())
		pe := l4cWantProv(t, "poll", err, "server_error", true)
		if pe.Status != 500 {
			t.Fatalf("status %d", pe.Status)
		}
	}
	want := []time.Duration{2000, 4000, 8000, 16000, 32000, 60000, 60000}
	if len(sleeps) != len(want) {
		t.Fatalf("sleeps %v", sleeps)
	}
	for i, w := range want {
		if sleeps[i] != w*time.Millisecond {
			t.Fatalf("sleeps %v, want %v ms", sleeps, want)
		}
	}
}

func TestL4cCibaDefinitiveAnswersAndAbortsDoNotBackOff(t *testing.T) {
	var sleeps int32
	mode := int32(0)
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.LoadInt32(&mode) == 0 {
			l4cReply(w, 200, `[]`)
			return
		}
		l4cReply(w, 200, `{"access_token":"at","token_type":"Bearer"}`)
	}, func(c *CibaClientConfig) {
		c.Sleep = func(ctx context.Context, d time.Duration) error { atomic.AddInt32(&sleeps, 1); return nil }
	})
	p := cl.Poller(l4cFlow(1))
	for i := 0; i < 3; i++ {
		_, err := p.Poll(context.Background())
		l4cWantProv(t, "not an object", err, "invalid_response", false)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Poll(cancelled); !errors.Is(err, errCibaAborted) {
		t.Fatalf("a cancelled poll is an abort: %v", err)
	}
	atomic.StoreInt32(&mode, 1)
	if r, err := p.Poll(context.Background()); err != nil || r.Status != "approved" {
		t.Fatalf("%+v %v", r, err)
	}
	if n := atomic.LoadInt32(&sleeps); n != 0 {
		t.Fatalf("neither a definitive error nor an abort delays the next poll (%d sleeps)", n)
	}
}

func TestL4cCibaPollOutcomes(t *testing.T) {
	poll := func(status int, body string) (CibaPollResult, error, *CibaPoller) {
		cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) { l4cReply(w, status, body) }, nil)
		p := cl.Poller(l4cFlow(1))
		r, err := p.Poll(context.Background())
		return r, err, p
	}
	if r, err, _ := poll(400, `{"error":"authorization_pending"}`); err != nil || r.Status != "pending" || r.IntervalSec != 1 {
		t.Fatalf("pending: %+v %v", r, err)
	}
	r, err, p := poll(400, `{"error":"slow_down"}`)
	if err != nil || r.Status != "pending" || r.IntervalSec != 6 || p.IntervalSec() != 6 {
		t.Fatalf("slow_down: %+v %v", r, err)
	}
	if r, err, _ := poll(400, `{"error":"access_denied"}`); err != nil || r.Status != "denied" || r.Error != "access_denied" {
		t.Fatalf("denied: %+v %v", r, err)
	}
	if r, err, _ := poll(400, `{"error":"expired_token"}`); err != nil || r.Status != "expired" {
		t.Fatalf("expired: %+v %v", r, err)
	}
	if _, err, _ := poll(400, `{"error":"weird"}`); err == nil {
		t.Fatal("an unknown code is an error")
	} else {
		l4cWantProv(t, "weird", err, "weird", false)
	}
	if r, err, _ := poll(299, `{"access_token":"at","token_type":"Bearer"}`); err != nil || r.Status != "approved" || r.Tokens == nil || r.Tokens.AccessToken != "at" {
		t.Fatalf("299: %+v %v", r, err)
	}
	if _, err, _ := poll(200, `{"token_type":"Bearer"}`); err == nil || !strings.Contains(err.Error(), "token response lacks access_token / token_type") {
		t.Fatalf("no access_token: %v", err)
	}
	if _, err, _ := poll(200, `{"access_token":"at"}`); err == nil || !strings.Contains(err.Error(), "token response lacks access_token / token_type") {
		t.Fatalf("no token_type: %v", err)
	}
}

func l4cScripted(t *testing.T, script []struct {
	status int
	body   string
}, hits *int32) *CibaClient {
	t.Helper()
	var clock int64 = 1000
	return l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		i := int(atomic.AddInt32(hits, 1)) - 1
		if i >= len(script) {
			i = len(script) - 1
		}
		l4cReply(w, script[i].status, script[i].body)
	}, func(c *CibaClientConfig) {
		c.Now = func() int64 { return clock }
		c.Sleep = func(ctx context.Context, d time.Duration) error { clock += d.Milliseconds(); return nil }
	})
}

func TestL4cCibaWaitCountsOnlyConsecutiveTransientFailures(t *testing.T) {
	type step = struct {
		status int
		body   string
	}
	fail, pend, ok := step{503, `{"error":"x"}`}, step{400, `{"error":"authorization_pending"}`}, step{200, `{"access_token":"at","token_type":"Bearer"}`}
	script := []step{fail, fail, fail, fail, pend, fail, fail, fail, fail, ok}
	var hits int32
	p := l4cScripted(t, script, &hits).Poller(l4cFlow(1))
	l4cWithin(t, "wait", func() {
		r, err := p.Wait(context.Background())
		if err != nil || r.Status != "approved" {
			t.Errorf("%+v %v", r, err)
		}
	})
	if n := atomic.LoadInt32(&hits); n != 10 {
		t.Fatalf("hits %d", n)
	}
}

func TestL4cCibaWaitGivesUpAfterFiveTransientFailures(t *testing.T) {
	var hits int32
	p := l4cScripted(t, []struct {
		status int
		body   string
	}{{503, `{"error":"x"}`}}, &hits).Poller(l4cFlow(1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l4cWithin(t, "wait", func() {
		_, err := p.Wait(ctx)
		l4cWantProv(t, "wait", err, "server_error", true)
	})
	if n := atomic.LoadInt32(&hits); n != 5 {
		t.Fatalf("five consecutive failures end the wait, got %d requests", n)
	}
}

func TestL4cCibaWaitStopsOnADefinitiveError(t *testing.T) {
	var hits int32
	p := l4cScripted(t, []struct {
		status int
		body   string
	}{{200, `[]`}}, &hits).Poller(l4cFlow(1))
	l4cWithin(t, "wait", func() {
		_, err := p.Wait(context.Background())
		l4cWantProv(t, "wait", err, "invalid_response", false)
	})
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Fatalf("a definitive error is not retried, got %d requests", n)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Wait(cancelled); !errors.Is(err, errCibaAborted) {
		t.Fatalf("a cancelled wait aborts: %v", err)
	}
}

func TestL4cCibaCancelledSleepAbortsThePoll(t *testing.T) {
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) { l4cReply(w, 200, `{"access_token":"at","token_type":"Bearer"}`) }, nil)
	flow := l4cFlow(5)
	flow.StartedAt = 1000 // the clock stands at 1000, so the poll must first wait out the interval
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, err := cl.Poller(flow).Poll(ctx); !errors.Is(err, errCibaAborted) || r.Status != "" {
		t.Fatalf("%+v %v", r, err)
	}
}
