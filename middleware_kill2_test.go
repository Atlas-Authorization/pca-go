package pca

import "testing"

type m2xZkHook struct{ calls *int }

func (h m2xZkHook) Verify(map[string]any) ZkHookResult {
	*h.calls++
	return ZkHookResult{Enforced: true, OK: true}
}

func TestM2xMwAuthorizeForwardsTheZkHook(t *testing.T) {
	r := newFaRig(t, false)
	r.f.p["zk_compliance"] = map[string]any{}
	r.f.resign()
	calls := 0
	h := g06mw(r, func(_ *RequirePCAOptions, az *AuthorizeOptions) { az.Zk = m2xZkHook{calls: &calls} }, nil)
	w, m := g06mwDo(t, h, r.f.p, g06req(nil, nil))
	if calls != 1 || w.Code != 200 {
		t.Fatalf("zk hook calls %d, status %d, body %v", calls, w.Code, m)
	}
}
