package pca

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestP5xGnapSignerSetHashReadsAMissingPublicKeyAsUndefined(t *testing.T) {
	hash := func(pk any, has bool) []byte {
		m := map[string]any{"role": "agent"}
		if has {
			m["publicKey"] = pk
		}
		h, err := gnapSignerSetHash([]any{m})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	missing, literal, null := hash(nil, false), hash("undefined", true), hash(nil, true)
	if !bytes.Equal(missing, literal) {
		t.Error("a missing publicKey reads as the string undefined")
	}
	if bytes.Equal(missing, null) {
		t.Error("a missing publicKey is not a null publicKey")
	}
}

// A compact JWS whose two segments total exactly the size limit is not refused as too long.
func TestP5xGnapJwsSegmentsAtTheSizeLimit(t *testing.T) {
	_, _, err := gnapJwsSegments("e30", strings.Repeat("A", DefaultMaxJWSBytes-3))
	if err != nil && strings.Contains(err.Error(), "too-long") {
		t.Fatalf("at the limit: %v", err)
	}
	_, _, err = gnapJwsSegments("e30", strings.Repeat("A", DefaultMaxJWSBytes-2))
	if err == nil || err.Error() != "non-canonical compact JWS: too-long" {
		t.Fatalf("over the limit: %v", err)
	}
}

func TestP5xGnapThresholdNamesAnUnknownAlgShare(t *testing.T) {
	a, _, _, set := n3wShareFix(t, false)
	bogus := n3wShare(t, "agent", a, set, map[string]any{"alg": "bogus"})
	v := gnapVerifyThreshold([]any{bogus}, []byte("m"), set, 1)
	if v["ok"] != false || v["reason"] != "share for role agent declares an unknown signature alg" {
		t.Fatalf("got %v", v)
	}
}

func p5xGrantReq() map[string]any {
	return map[string]any{"access_token": map[string]any{"access": []any{"files"}}}
}

func p5xGrantOpts(tag string) GnapGrantOptions {
	return GnapGrantOptions{IssuerSecret: killFixKey("p5x-gi-" + tag), HasHolder: true, Holder: killFixKey("p5x-gh-" + tag).Public}
}

func TestP5xGnapGrantRootBindsAnEmptyAgentBindingByDefault(t *testing.T) {
	res, err := GnapGrantRequestToCapability(p5xGrantReq(), p5xGrantOpts("ab"))
	if err != nil {
		t.Fatal(err)
	}
	env := ReadEnvelope(res.Grant)
	ab, ok := env["agent_binding"].(map[string]any)
	if !ok || len(ab) != 0 {
		t.Fatalf("agent_binding %v", env["agent_binding"])
	}
}

func TestP5xGnapGrantRefusesAnUnhashableInteract(t *testing.T) {
	req := p5xGrantReq()
	req["interact"] = map[string]any{"start": math.NaN()}
	if res, err := GnapGrantRequestToCapability(req, p5xGrantOpts("nan")); err == nil || res != nil {
		t.Fatalf("got %v %v", res, err)
	}
}

func TestP5xGnapDelegatedGrantPropagatesAnIssuerChainError(t *testing.T) {
	_, want := GnapGrantedAccessOf([]any{nil})
	if want == nil {
		t.Fatal("precondition: a nil chain entry must be refused")
	}
	o := p5xGrantOpts("dc")
	o.Parent = map[string]any{}
	o.IssuerChain = []any{nil}
	res, err := GnapGrantRequestToCapability(p5xGrantReq(), o)
	if res != nil || err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v %v, want %v", res, err, want)
	}
}

func TestP5xGnapStepUpPropagatesARequestWithoutAccess(t *testing.T) {
	root, err := GnapGrantRequestToCapability(p5xGrantReq(), p5xGrantOpts("su"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := GnapRequestRequiresStepUp(map[string]any{}, root.Chain, nil)
	if r != nil || err == nil || err.Error() != "grant request must carry access_token.access (single-token request)" {
		t.Fatalf("got %v %v", r, err)
	}
}

func TestP5xGnapCompleteContinuationRefusesAnInvalidThreshold(t *testing.T) {
	g := killFixGrant(t)
	set := []any{map[string]any{"role": "agent", "publicKey": g.Agent.Public}}
	params := map[string]any{"amount_cents": 500}
	digest, err := ParamsDigest(params)
	if err != nil {
		t.Fatal(err)
	}
	out, err := GnapCompleteContinuation(GnapContinuationArgs{Grant: g.Grant, Chain: []map[string]any{g.Grant},
		Plan:   []map[string]any{{"id": "n1", "verb": "refund", "resource": "orders/1", "params_digest": digest}},
		NodeID: "n1", Params: params, Counter: 1, Aud: killFixAud, NowMs: killFixNow, AgentLeaf: g.Agent, SignerSet: set, T: 5})
	if out != nil || err == nil || !strings.Contains(err.Error(), "t must be 1, 2 or 3") {
		t.Fatalf("got %v %v", out, err)
	}
}
