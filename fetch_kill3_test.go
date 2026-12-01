package pca

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A request that carries a valid PCActn is handed on to the next handler (the guard does not turn it into a refusal).
func TestP7xWithPCAPassesAValidAction(t *testing.T) {
	g := killFixGrant(t)
	p := killFixPCActn(t, g, killAction{})
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	opts := RequirePCAOptions{Audience: killFixAud, SignatureOnly: true, InsecureSkipPlanRootCheck: true,
		Now:          func() int64 { return killFixNow },
		ResolveGrant: func(string) (map[string]any, error) { return g.Grant, nil }}
	h, err := WithPCA(opts, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true }))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://localhost/refunds", nil)
	req.Header.Set(PCAHeader, b64.EncodeToString(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !ran || rec.Code != 200 {
		t.Fatalf("ran=%t code=%d body=%s", ran, rec.Code, rec.Body.String())
	}
}
