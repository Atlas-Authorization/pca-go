package pca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// a path the proof cannot be canonically bound over (a lone surrogate) is refused as unbindable, not as a digest mismatch
func TestL13GatewayUnbindablePath(t *testing.T) {
	o, r := gwWorkerSignedFixture(t)
	path := "/orders\xed\xa0\x80"
	o.Gateway.Routes = []GatewayRoute{{Path: path, Capability: GatewayCapability{Verb: "refund"}}}
	req := GatewayRequest{Method: "POST", Path: path, Query: new(string), Headers: map[string]any{"PCA-Action": r.Headers["PCA-Action"]}}
	d := GatewayAuthorize(req, &o.Gateway)
	if d.Allow || d.Code != "request-mismatch" || !strings.HasPrefix(d.Reason, "the request cannot be bound: ") {
		t.Fatalf("decision: %+v", d)
	}
}

// a full-policy refusal that is neither a replay nor an operation failure is a plain proof rejection
func TestL13GatewayFullPolicyRevokedIsNotCapability(t *testing.T) {
	o, _ := gwWorkerSignedFixture(t)
	g := killFixGrant(t)
	q := new(string)
	bind := false
	binding, err := GatewayRequestBinding(GatewayRequest{Method: "POST", Path: "/orders", Query: q}, &GatewayBindOptions{Body: &bind})
	if err != nil {
		t.Fatal(err)
	}
	params, err := GatewayBindParams(map[string]any{}, binding)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(killFixPCActn(t, g, killAction{Params: params}))
	if err != nil {
		t.Fatal(err)
	}
	o.Gateway.PolicyMode = "full"
	o.Gateway.ReplayGuard = nil
	o.Gateway.Full = &GatewayFullPolicy{
		ParamsFn: func(GatewayRequest) (map[string]any, error) { return map[string]any{}, nil },
		Input: AuthorizeInput{
			StateStore: NewMemoryStateStore(),
			IsRevoked:  func(_, _ map[string]any) (bool, error) { return true, nil },
		},
	}
	req := GatewayRequest{Method: "POST", Path: "/orders", Query: q, Headers: map[string]any{"PCA-Action": B64u(raw)}}
	d := GatewayAuthorize(req, &o.Gateway)
	if d.Allow || d.PolicyVerdict == nil {
		t.Fatalf("the full policy was not reached: %+v", d)
	}
	if d.Code == "insufficient-capability" || d.Code == "replayed-proof" {
		t.Errorf("a revoked proof is a plain rejection: %+v", d)
	}
}

func TestL13GwQueryOfTargetEmptyPath(t *testing.T) {
	if got := gwQueryOfTarget("?a=1"); got != "a=1" {
		t.Errorf("query of a bare target: %q", got)
	}
}

func TestL13GwHeaderOptionsSortsUnknownHeaders(t *testing.T) {
	h := map[string]string{}
	var want []string
	for i := 0; i < 12; i++ {
		k := fmt.Sprintf("x-zz-%02d", i)
		h[k] = "v"
		want = append(want, k)
	}
	out := gwHeaderOptions(h)
	if len(out) != len(want) {
		t.Fatalf("got %d headers", len(out))
	}
	for i, o := range out {
		hd, _ := o.(map[string]any)["header"].(map[string]any)
		if hd["key"] != want[i] {
			t.Fatalf("header %d is %v, want %s", i, hd["key"], want[i])
		}
	}
}
