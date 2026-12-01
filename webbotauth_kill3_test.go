package pca

import (
	"encoding/base64"
	"math"
	"strings"
	"testing"
)

func TestK12xWbaIndexTopLevelSkipsQuotedChar(t *testing.T) {
	if got := wbaIndexTopLevel(`"a=b"=c`, '='); got != 5 {
		t.Fatalf("a quoted = is not top level: %d", got)
	}
}

func TestK12xWbaSignInputErrors(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	in := l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["components"] = "x"
	if out, err := WebBotAuthSign(in); err == nil || out != nil || err.Error() != "components is not an array" {
		t.Fatalf("components: %v %v", out, err)
	}
	// the URL is checked before the agent directory: a non-string URL is reported first
	in = l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["url"] = 5.0
	in["agentDirectoryUrl"] = 5.0
	if out, err := WebBotAuthSign(in); err == nil || out != nil || err.Error() != "Invalid URL" {
		t.Fatalf("url: %v %v", out, err)
	}
	in = l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["agentDirectoryUrl"] = 5.0
	if out, err := WebBotAuthSign(in); err == nil || out != nil || err.Error() != "s.replace is not a function" {
		t.Fatalf("agent url: %v %v", out, err)
	}
	in = l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["key"] = 5.0
	if out, err := WebBotAuthSign(in); err == nil || out != nil {
		t.Fatalf("a bad key must be refused: %v %v", out, err)
	}
}

func TestK12xWbaSignTrailingQuestionMarkHasNoQuery(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	out, err := WebBotAuthSign(l14SignIn(kp, keyid, "https://example.com/a?", 1700000000))
	if err != nil || len(out["covered"].([]any)) != 3 {
		t.Fatalf("an empty query is not covered: %v %v", out, err)
	}
}

func TestK12xWbaSignWithProofCoverHeadersError(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	g := killFixGrant(t)
	in := l14SignIn(kp, keyid, "https://example.com/a", 1700000000)
	in["pcactn"] = killFixPCActn(t, g, killAction{})
	in["coverHeaders"] = 5.0
	if out, err := WebBotAuthSignWithProof(in); err == nil || out != nil || err.Error() != "coverHeaders is not iterable" {
		t.Fatalf("got %v %v", out, err)
	}
}

func TestK12xWbaResolveFromJwksEdges(t *testing.T) {
	if x, found, err := wbaResolveFromJwks("k", map[string]any{}, 0, 0); err == nil || found || x != "" || err.Error() != "opts.jwks.keys.find is not a function" {
		t.Fatalf("no keys: %q %v %v", x, found, err)
	}
	if x, found, err := wbaResolveFromJwks("k", map[string]any{"keys": []any{nil}}, 0, 0); err == nil || found || x != "" || !strings.Contains(err.Error(), "reading 'kid'") {
		t.Fatalf("null key: %q %v %v", x, found, err)
	}
	for name, v := range map[string]any{"string": "x", "nan": math.NaN(), "inf": math.Inf(1)} {
		for _, bound := range []string{"nbf", "exp"} {
			jwks := map[string]any{"keys": []any{map[string]any{"kid": "k", "x": "AAAA", bound: v}}}
			if x, found, err := wbaResolveFromJwks("k", jwks, 0, 0); err != nil || found || x != "" {
				t.Fatalf("%s %s bound: %q %v %v", name, bound, x, found, err)
			}
		}
	}
}

func TestK12xWbaVerifyResolveKeyNotAFunction(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	si, sg := l14Signed(t, l14SignIn(kp, keyid, url, 1700000000))
	opts := l14Opts(kp, keyid)
	opts["resolveKey"] = "not a function"
	r := WebBotAuthVerify(l14Req(url, si, sg), opts)
	if r["valid"] != false || r["reason"] != "verification failed (fail closed): opts.resolveKey is not a function" {
		t.Fatalf("got %v", r)
	}
}

type k12xClaimRecorder struct{ until, now float64 }

func (c *k12xClaimRecorder) Claim(key string, until, now float64) (bool, error) {
	c.until, c.now = until, now
	return true, nil
}

// A signature with neither created nor expires is remembered for an hour from now.
func TestK12xWbaVerifyReplayRetentionWithoutCreatedOrExpires(t *testing.T) {
	kp, keyid := l14WbaKey(t)
	url := "https://example.com/a"
	params := `("@authority" "@method" "@path");keyid="` + keyid + `";alg="` + WebBotAuthAlg + `";tag="` + WebBotAuthTag + `"`
	base := "\"@authority\": example.com\n\"@method\": GET\n\"@path\": /a\n\"@signature-params\": " + params
	si := "sig1=" + params
	sg := "sig1=:" + base64.StdEncoding.EncodeToString(kp.Sign([]byte(base))) + ":"
	rec := &k12xClaimRecorder{}
	opts := l14Opts(kp, keyid)
	opts["maxLifetimeSec"] = math.Inf(1)
	opts["requireExpires"] = false
	opts["replayCache"] = rec
	r := WebBotAuthVerify(l14Req(url, si, sg), opts)
	if r["valid"] != true {
		t.Fatalf("got %v", r)
	}
	if rec.until != 1700000010+3600 || rec.now != 1700000010 {
		t.Fatalf("claim until %v now %v", rec.until, rec.now)
	}
}
