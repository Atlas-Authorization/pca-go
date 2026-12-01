package pca

import (
	"context"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// requested_expiry goes out as the shortest decimal of the requested seconds, with no padded fraction.
func TestK2xCibaRequestedExpiryWireForm(t *testing.T) {
	var got string
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm.Get("requested_expiry")
		l4cReply(w, 200, `{"auth_req_id":"a","expires_in":60}`)
	}, nil)
	f, err := l4cInit(cl, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := strconv.FormatFloat(f.Request.RequestedExpiry, 'f', -1, 64)
	if got == "" || got != want {
		t.Fatalf("sent %q, want %q", got, want)
	}
}

// A flow is expired from the instant its lifetime has run, and not before.
func TestK2xCibaPollExpiresExactlyAtTheDeadline(t *testing.T) {
	var clock int64
	var hits int32
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		l4cReply(w, 400, `{"error":"authorization_pending"}`)
	}, func(c *CibaClientConfig) { c.Now = func() int64 { return clock } })
	flow := CibaFlow{AuthReqID: "a", ExpiresInSec: 60, IntervalSec: 1, StartedAt: 1000}

	clock = 61000
	r, err := cl.Poller(flow).Poll(context.Background())
	if err != nil || r.Status != "expired" || atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("at the deadline: %+v %v hits %d", r, err, atomic.LoadInt32(&hits))
	}
	clock = 60999
	r, err = cl.Poller(flow).Poll(context.Background())
	if err != nil || r.Status != "pending" || atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("before the deadline: %+v %v hits %d", r, err, atomic.LoadInt32(&hits))
	}
}

// After an answer the next poll waits a full interval from now.
func TestK2xCibaNextPollWaitsOneIntervalAfterAnAnswer(t *testing.T) {
	var sleeps []time.Duration
	cl := l4cCiba(t, func(w http.ResponseWriter, r *http.Request) {
		l4cReply(w, 400, `{"error":"authorization_pending"}`)
	}, func(c *CibaClientConfig) {
		c.Sleep = func(ctx context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }
	})
	p := cl.Poller(l4cFlow(1))
	for i := 0; i < 2; i++ {
		if r, err := p.Poll(context.Background()); err != nil || r.Status != "pending" {
			t.Fatalf("poll %d: %+v %v", i, r, err)
		}
	}
	if len(sleeps) != 1 || sleeps[0] != 1000*time.Millisecond {
		t.Fatalf("sleeps %v", sleeps)
	}
}
