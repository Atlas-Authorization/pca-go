package pca

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestN2zSiemNormalizeIgnoresNullChecks(t *testing.T) {
	rec := map[string]any{"verify": map[string]any{"allow": true, "checks": nil}}
	n, err := siemNormalize(rec, SiemSerializeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := n.checks.(map[string]any); !ok || len(m) != 0 {
		t.Fatalf("null checks are an empty object: %#v", n.checks)
	}
}

func TestN2zSiemCefHeaderEscape(t *testing.T) {
	cases := map[string]string{
		"a|b":       `a\|b`,
		`a\b`:       `a\\b`,
		"a\r\nb":    "a b",
		"a\n\n\nb":  "a b",
		"a\nb\nc":   "a b c",
		"\n":        " ",
		"x\r":       "x ",
		"plain":     "plain",
		"a\n\r\nb|": `a b\|`,
	}
	for in, want := range cases {
		if got := siemCefHeaderEscape(in); got != want {
			t.Fatalf("%q: %q want %q", in, got, want)
		}
	}
}

func TestN2zSiemMappersRefuseANonObject(t *testing.T) {
	if m, err := SiemToOcsfEvent("x", SiemSerializeOptions{}); err == nil || m != nil {
		t.Fatalf("ocsf: %v %v", m, err)
	}
	if e, err := SiemFormatDecision("x", SiemFormatOCSF, SiemSerializeOptions{}); err == nil || e.Format != "" || e.Line != "" || e.Object != nil {
		t.Fatalf("format: %v %v", e, err)
	}
}

type n2zSink struct{ delivered int }

func (s *n2zSink) Name() string   { return "n2z" }
func (s *n2zSink) Format() string { return SiemFormatOCSF }
func (s *n2zSink) Deliver(events []SiemEvent) SiemSinkResult {
	s.delivered++
	return SiemSinkResult{OK: true}
}

func TestN2zSiemExportBatchSinkAndSkips(t *testing.T) {
	var seen []string
	opts := SiemExportOptions{OnError: func(err error, sink string, count int) { seen = append(seen, sink+"|"+err.Error()) }}
	res := SiemExportBatch([]any{map[string]any{}}, nil, opts)
	if res.OK || res.Error != "a sink is required" || len(seen) != 1 || seen[0] != "(unknown sink)|a sink is required" {
		t.Fatalf("%+v %v", res, seen)
	}
	s := &n2zSink{}
	res = SiemExportBatch([]any{"not an object"}, s, SiemExportOptions{})
	if res.OK || res.Error != "no record could be serialized" || res.Skipped != 1 || res.Format != SiemFormatOCSF || s.delivered != 0 {
		t.Fatalf("%+v delivered %d", res, s.delivered)
	}
	res = SiemExportBatch([]any{"not an object", map[string]any{}}, s, SiemExportOptions{})
	if !res.OK || res.Delivered != 1 || res.Skipped != 1 || s.delivered != 1 {
		t.Fatalf("%+v delivered %d", res, s.delivered)
	}
}

func n2zHTTPSink(fetch SiemFetch, timeout *float64) SiemSink {
	return SiemHttpSink("http://example.invalid/ingest", SiemHttpSinkOptions{Format: SiemFormatOCSF, Fetch: fetch, TimeoutMs: timeout})
}

var n2zEvents = []SiemEvent{{Format: SiemFormatOCSF, Line: "{}"}}

// A timeout that is not a positive finite number is ignored: a fetch that takes 100 ms still succeeds.
func TestN2zSiemHTTPTimeoutIgnoredWhenNotPositive(t *testing.T) {
	slow := func(ctx context.Context, url string, in SiemFetchInit) (SiemFetchResponse, error) {
		time.Sleep(100 * time.Millisecond)
		return SiemFetchResponse{OK: true, Status: 200}, nil
	}
	zero := 0.0
	neg := -1.0
	nan := zero / zero
	for _, v := range []*float64{nil, &zero, &neg, &nan} {
		if res := n2zHTTPSink(slow, v).Deliver(n2zEvents); !res.OK {
			t.Fatalf("timeout %v: %v", v, res.Error)
		}
	}
}

func TestN2zSiemHTTPTimeoutIsHonoured(t *testing.T) {
	hang := func(ctx context.Context, url string, in SiemFetchInit) (SiemFetchResponse, error) {
		<-ctx.Done()
		return SiemFetchResponse{}, ctx.Err()
	}
	ms := 50.0
	start := time.Now()
	res := n2zHTTPSink(hang, &ms).Deliver(n2zEvents)
	if res.OK || res.Error == nil || *res.Error != "delivery timed out" {
		t.Fatalf("%+v", res)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the 50 ms timeout was not applied: %v", time.Since(start))
	}
}

func TestN2zSiemHTTPPanickingFetchIsAFailedResult(t *testing.T) {
	boom := func(ctx context.Context, url string, in SiemFetchInit) (SiemFetchResponse, error) {
		panic("boom")
	}
	start := time.Now()
	res := n2zHTTPSink(boom, nil).Deliver(n2zEvents)
	if res.OK || res.Error == nil || !strings.Contains(*res.Error, "boom") {
		t.Fatalf("%+v", res)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("a panicking fetch must fail at once: %v", time.Since(start))
	}
}
