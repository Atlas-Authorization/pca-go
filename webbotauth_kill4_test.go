package pca

import (
	"encoding/base64"
	"math"
	"testing"
)

// p2xCreatedOnly builds a request signed with `created` but no `expires`.
func p2xCreatedOnly(t *testing.T) (map[string]any, *KeyPair, string) {
	t.Helper()
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	params := `("@authority" "@method" "@path");created=1700000000;keyid="` + keyid + `";alg="` + WebBotAuthAlg + `";tag="` + WebBotAuthTag + `"`
	base := "\"@authority\": example.com\n\"@method\": GET\n\"@path\": /a\n\"@signature-params\": " + params
	si := "sig1=" + params
	sg := "sig1=:" + base64.StdEncoding.EncodeToString(kp.Sign([]byte(base))) + ":"
	return l14Req(url, si, sg), kp, keyid
}

// With created but no expires, the replay claim is kept for the lifetime bound after created (one hour when the bound is unlimited).
func TestP2xWbaReplayRetentionFromCreated(t *testing.T) {
	req, kp, keyid := p2xCreatedOnly(t)
	for name, c := range map[string]struct {
		maxLife any
		want    float64
	}{
		"default bound": {nil, 1700000000 + 300},
		"explicit 120":  {120.0, 1700000000 + 120},
		"unlimited":     {math.Inf(1), 1700000000 + 3600},
	} {
		rec := &k12xClaimRecorder{}
		opts := l14Opts(kp, keyid)
		opts["requireExpires"] = false
		opts["replayCache"] = rec
		if c.maxLife != nil {
			opts["maxLifetimeSec"] = c.maxLife
		}
		if r := WebBotAuthVerify(req, opts); r["valid"] != true {
			t.Fatalf("%s: %v", name, r)
		}
		if rec.until != c.want {
			t.Errorf("%s: claim until %v, want %v", name, rec.until, c.want)
		}
	}
}

// With expires, the claim is kept until expires plus the skew.
func TestP2xWbaReplayRetentionFromExpires(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	si, sg := l14Signed(t, l14SignIn(kp, keyid, url, 1700000000)) // expires 1700000060
	rec := &k12xClaimRecorder{}
	opts := l14Opts(kp, keyid)
	opts["clockSkewSec"] = 5.0
	opts["replayCache"] = rec
	if r := WebBotAuthVerify(l14Req(url, si, sg), opts); r["valid"] != true {
		t.Fatalf("%v", r)
	}
	if rec.until != 1700000065 {
		t.Fatalf("claim until %v", rec.until)
	}
}

// Malformed options are errors, never silently ignored.
func TestP2xWbaVerifyOptionErrors(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	si, sg := l14Signed(t, l14SignIn(kp, keyid, url, 1700000000))
	cases := map[string]struct {
		edit func(req, opts map[string]any)
		want string
	}{
		"requiredComponents not iterable": {func(req, opts map[string]any) { opts["requiredComponents"] = 5.0 }, "requiredComponents is not iterable"},
		"url not a string":                {func(req, opts map[string]any) { req["url"] = 5.0 }, "req.url.indexOf is not a function"},
		"maxAgeSec not a number":          {func(req, opts map[string]any) { opts["maxAgeSec"] = "x" }, "maxAgeSec must be a number"},
		"replayCache without claim":       {func(req, opts map[string]any) { opts["replayCache"] = "x" }, "opts.replayCache.claim is not a function"},
	}
	for name, c := range cases {
		req := l14Req(url, si, sg)
		opts := l14Opts(kp, keyid)
		c.edit(req, opts)
		r, err := wbaVerify(req, opts)
		if err == nil || err.Error() != c.want || r != nil {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}
