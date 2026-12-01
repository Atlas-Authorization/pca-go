package pca

import (
	"encoding/json"
	"testing"
)

func glkAdmin() map[string]any { return map[string]any{"admin": true} }

func glkRec(t *testing.T, kp *KeyPair, mut func(m map[string]any)) map[string]any {
	t.Helper()
	m := g04Lease()
	if mut != nil {
		mut(m)
	}
	rec, err := SignLease(kp, m)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func glkPost(h func(*GrantsHTTPRequest) GrantsHTTPResponse, path string, body any) GrantsHTTPResponse {
	return h(&GrantsHTTPRequest{Method: "POST", Path: path, Body: body, Who: glkAdmin()})
}

func glkSeq2(seq2 int64, renewed, expires int64, just string, extra func(m map[string]any)) func(m map[string]any) {
	return func(m map[string]any) {
		m["seq"], m["renewed_at"], m["expires_at"], m["justification_digest"] = jnum(seq2), jnum(renewed), jnum(expires), just
		if extra != nil {
			extra(m)
		}
	}
}

func TestGrantsLeaseKillHTTPStatuses(t *testing.T) {
	kp := grantsKP("glk-auth")
	other := grantsKP("glk-other")
	newH := func(pol LeasePolicy) (*LeaseRegistry, func(*GrantsHTTPRequest) GrantsHTTPResponse) {
		pol.Authorities = []string{kp.Public}
		reg := NewLeaseRegistry(pol, NewMemoryAtomicKV())
		return reg, LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
	}
	post := func(h func(*GrantsHTTPRequest) GrantsHTTPResponse, rec any) GrantsHTTPResponse {
		return glkPost(h, "/pca/leases", map[string]any{"lease": rec})
	}
	want := func(name string, r GrantsHTTPResponse, status int, code string) {
		t.Helper()
		b, _ := r.Body.(map[string]any)
		if r.Status != status || b["error"] != code {
			t.Errorf("%s: got %d %v, want %d %s", name, r.Status, r.Body, status, code)
		}
	}
	// a first record, then each way the next one can be refused
	cases := []struct {
		name   string
		status int
		code   string
		pol    LeasePolicy
		first  bool
		rec    func(t *testing.T) map[string]any
		pre    func(reg *LeaseRegistry)
	}{
		{"bad_seq", 409, "bad_seq", LeasePolicy{}, false, func(t *testing.T) map[string]any { return glkRec(t, kp, glkSeq2(2, 150, 250, "J2", nil)) }, nil},
		{"stale_seq", 409, "stale_seq", LeasePolicy{}, false, func(t *testing.T) map[string]any { return glkRec(t, kp, nil) }, func(reg *LeaseRegistry) {
			for _, mut := range []func(m map[string]any){nil, glkSeq2(2, 150, 250, "J2", nil)} {
				if r := reg.Accept(glkRec(t, kp, mut), nil); !r.Ok {
					t.Fatal(r)
				}
			}
		}},
		{"lease_fork", 409, "lease_fork", LeasePolicy{}, true, func(t *testing.T) map[string]any {
			return glkRec(t, kp, func(m map[string]any) { m["justification_digest"] = "J9" })
		}, nil},
		{"renewal_mismatch", 422, "renewal_mismatch", LeasePolicy{}, true, func(t *testing.T) map[string]any {
			return glkRec(t, kp, glkSeq2(2, 150, 250, "J2", func(m map[string]any) { m["holder"] = "H2" }))
		}, nil},
		{"expired_lease", 409, "expired_lease", LeasePolicy{}, true, func(t *testing.T) map[string]any { return glkRec(t, kp, glkSeq2(2, 200, 300, "J2", nil)) }, nil},
		{"not_extending", 422, "not_extending", LeasePolicy{}, true, func(t *testing.T) map[string]any { return glkRec(t, kp, glkSeq2(2, 150, 200, "J2", nil)) }, nil},
		{"stale_justification", 422, "stale_justification", LeasePolicy{}, true, func(t *testing.T) map[string]any { return glkRec(t, kp, glkSeq2(2, 150, 250, "J1", nil)) }, nil},
		{"over_max_ttl", 422, "over_max_ttl", LeasePolicy{}, false, func(t *testing.T) map[string]any {
			m := g04Lease()
			m["expires_at"] = jnum(1500)
			rec, err := SignLeaseUnsafeOverCap(kp, m)
			if err != nil {
				t.Fatal(err)
			}
			return rec
		}, nil},
		{"ttl_ceiling", 422, "ttl_ceiling", LeasePolicy{MaxTtlCeiling: func() *int64 { n := int64(500); return &n }()}, false, func(t *testing.T) map[string]any { return glkRec(t, kp, nil) }, nil},
		{"sod", 403, "sod", LeasePolicy{}, false, func(t *testing.T) map[string]any {
			return glkRec(t, kp, func(m map[string]any) { m["approvers"] = []any{} })
		}, nil},
		{"unknown_authority", 403, "unknown_authority", LeasePolicy{}, false, func(t *testing.T) map[string]any {
			rec, err := SignLease(other, g04Lease())
			if err != nil {
				t.Fatal(err)
			}
			return rec
		}, nil},
		{"revoked", 409, "revoked", LeasePolicy{}, false, func(t *testing.T) map[string]any { return glkRec(t, kp, nil) }, func(reg *LeaseRegistry) {
			rev, err := SignLeaseRevocation(kp, map[string]any{"target": "lease", "value": "L1", "revoked_at": jnum(500)})
			if err != nil {
				t.Fatal(err)
			}
			if code, _ := reg.Revoke(rev); code != "" {
				t.Fatal(code)
			}
		}},
	}
	for _, c := range cases {
		reg, h := newH(c.pol)
		if c.pre != nil {
			c.pre(reg)
		}
		if c.first {
			if r := post(h, glkRec(t, kp, nil)); r.Status != 201 {
				t.Fatalf("%s: first record: %d %v", c.name, r.Status, r.Body)
			}
		}
		want(c.name, post(h, c.rec(t)), c.status, c.code)
	}
}

func TestGrantsLeaseKillHTTPGuards(t *testing.T) {
	kp := grantsKP("glk-auth")
	reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, NewMemoryAtomicKV())
	h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
	// no authenticator: unauthenticated, not a server error
	noAuth := LeaseResourceHandler(reg, LeaseHTTPOptions{})
	if r := noAuth(&GrantsHTTPRequest{Method: "POST", Path: "/pca/leases", Who: glkAdmin()}); r.Status != 401 {
		t.Fatalf("no authenticator: %d %v", r.Status, r.Body)
	}
	// a panicking authenticator is a 500 server_error
	boom := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: func(*GrantsHTTPRequest) map[string]any { panic("boom") }})
	r := boom(&GrantsHTTPRequest{Method: "GET", Path: "/pca/leases/L1"})
	if b, _ := r.Body.(map[string]any); r.Status != 500 || b["error"] != "server_error" {
		t.Fatalf("panic: %d %v", r.Status, r.Body)
	}
	// anything outside /pca/leases is 404, including paths too short to name a resource
	for _, p := range []string{"/", "/pca", "/x/leases", "/pca/other"} {
		if r := glkPost(h, p, map[string]any{"lease": glkRec(t, kp, nil)}); r.Status != 404 {
			t.Errorf("%s: %d %v", p, r.Status, r.Body)
		}
	}
}

func TestGrantsLeaseKillChainMustBeAllStrings(t *testing.T) {
	kp := grantsKP("glk-auth")
	post := func(chain []any) GrantsHTTPResponse {
		reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, NewMemoryAtomicKV())
		h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
		return glkPost(h, "/pca/leases", map[string]any{"lease": glkRec(t, kp, nil), "chain": chain})
	}
	if r := post([]any{"A1"}); r.Status != 403 {
		t.Fatalf("approver in the chain: %d %v", r.Status, r.Body)
	}
	// one non-string entry voids the whole chain
	if r := post([]any{"A1", json.Number("5")}); r.Status != 201 {
		t.Fatalf("malformed chain must be ignored: %d %v", r.Status, r.Body)
	}
}

func TestGrantsLeaseKillCheckUsesHandlerClock(t *testing.T) {
	kp := grantsKP("glk-auth")
	reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, NewMemoryAtomicKV())
	reg.clock = func() int64 { return 1 << 50 }
	rec := glkRec(t, kp, nil)
	if r := reg.Accept(rec, nil); !r.Ok {
		t.Fatal(r)
	}
	h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho, Now: func() int64 { return 150 }})
	r := glkPost(h, "/pca/leases/L1/check", map[string]any{"lease": rec})
	if b, _ := r.Body.(map[string]any); r.Status != 200 || b["decision"] != "allow" {
		t.Fatalf("handler clock: %d %v", r.Status, r.Body)
	}
	// without a handler clock the registry clock decides
	h2 := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
	r = glkPost(h2, "/pca/leases/L1/check", map[string]any{"lease": rec})
	if b, _ := r.Body.(map[string]any); r.Status != 403 || b["decision"] != "deny" {
		t.Fatalf("registry clock: %d %v", r.Status, r.Body)
	}
}

func TestGrantsLeaseKillRenew(t *testing.T) {
	kp := grantsKP("glk-auth")
	reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, NewMemoryAtomicKV())
	if r := reg.Accept(glkRec(t, kp, nil), nil); !r.Ok {
		t.Fatal(r)
	}
	code := func(o LeaseRenewOptions, id string) any { return RenewLease(kp, reg, id, o)["code"] }
	ok := LeaseRenewOptions{Now: jnum(150), Increment: jnum(100), JustificationDigest: "J2"}
	for name, o := range map[string]LeaseRenewOptions{
		"now not an integer":       {Now: json.Number("2.5"), Increment: jnum(100), JustificationDigest: "J2"},
		"increment not an integer": {Now: jnum(150), Increment: json.Number("2.5"), JustificationDigest: "J2"},
		"increment below one":      {Now: jnum(150), Increment: jnum(0), JustificationDigest: "J2"},
	} {
		if c := code(o, "nope"); c != "bad_input" {
			t.Errorf("%s: %v", name, c)
		}
	}
	if c := code(ok, "nope"); c != "unknown_lease" {
		t.Errorf("unknown lease: %v", c)
	}
	veto := ok
	veto.Veto = func(map[string]any) bool { return true }
	if c := code(veto, "L1"); c != "vetoed" {
		t.Errorf("veto: %v", c)
	}
	if r := RenewLease(kp, reg, "L1", ok); r["ok"] != true {
		t.Errorf("renew: %v", r)
	}
}

func TestGrantsLeaseKillBrokenStore(t *testing.T) {
	bp := NewBlueprintRegistry([]string{"op"}, brokenKv{})
	if b, err := bp.Get("K"); err == nil || b != nil {
		t.Fatalf("Get over a broken store: %v %v", b, err)
	}
	kp := grantsKP("glk-auth")
	if r, err := GroupKill(kp, bp, "K", GroupKillOptions{Now: jnum(5)}); err == nil || r != nil {
		t.Fatalf("GroupKill over a broken store: %v %v", r, err)
	}
}

func TestGrantsLeaseKillAdmission(t *testing.T) {
	bp := map[string]any{"runtime_pins": []any{map[string]any{"model_id": "m"}}}
	r := AdmitWithEvidence(bp, func() (any, error) { panic("boom") })
	if r["admitted"] != false || r["code"] != "verifier_error" || r["reason"] != "Error" {
		t.Fatalf("a panicking verifier is a denial: %v", r)
	}
	if err := NewAdmissionRegistry().Admit("i", nil, jnum(5)); err == nil || err.Error() != "admit: no blueprint" {
		t.Fatalf("Admit without a blueprint: %v", err)
	}
}
