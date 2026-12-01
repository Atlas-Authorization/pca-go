package pca

// Behaviour tests for the sandbox policy logic: receipt chain refusals, authorization binding, policy shape, runtime claims,
// the handle table (copies, defaults, refusal reasons), egress admission and claims, private-address classification and the
// attestation-to-trust bridge.

import (
	"errors"
	"testing"
)

const sbxKillLoneSurrogate = "\xed\xa0\x80"

func sbxKillAuth(t *testing.T, verb string, params map[string]any) (map[string]any, map[string]any) {
	t.Helper()
	d, err := HashCanonical(params)
	if err != nil {
		t.Fatal(err)
	}
	op := map[string]any{"verb": verb, "resource": "r", "params": params}
	res := map[string]any{"allow": true, "operation": map[string]any{"verb": verb, "resource": "r", "params_digest": d, "id": "op1"}}
	return res, op
}

func sbxKillTable(exec map[string]HandleExecutor) *HandleTable {
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	return NewHandleTable("os_confined", log, exec, func() float64 { return 1 })
}

func TestSbxKillAppendRefusesUnhashableEntry(t *testing.T) {
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	r, err := log.Append("none", map[string]any{"x": sbxKillLoneSurrogate})
	if err == nil || r != nil || len(log.Entries) != 0 {
		t.Fatalf("an entry outside the canonical profile is refused and not appended: %v %v %d", r, err, len(log.Entries))
	}
	if _, err := log.Append("none", map[string]any{"x": "ok"}); err != nil {
		t.Fatal(err)
	}
}

func TestSbxKillIsAuthorizedForBinding(t *testing.T) {
	hEmpty, _ := HashCanonical(map[string]any{})
	hNil, _ := HashCanonical(nil)
	bound := func(verb, resource, digest any) map[string]any {
		return map[string]any{"verb": verb, "resource": resource, "params_digest": digest}
	}
	allow := func(b map[string]any) map[string]any { return map[string]any{"allow": true, "operation": b} }
	good := map[string]any{"verb": "v", "resource": "r", "params": map[string]any{}}
	if !SandboxIsAuthorizedFor(allow(bound("v", "r", hEmpty)), good) {
		t.Fatal("an exactly bound operation is authorized")
	}
	cases := []struct {
		name string
		res  any
		op   any
	}{
		{"empty verb", allow(bound("", "r", hEmpty)), map[string]any{"verb": "", "resource": "r", "params": map[string]any{}}},
		{"empty resource", allow(bound("v", "", hEmpty)), map[string]any{"verb": "v", "resource": "", "params": map[string]any{}}},
		{"no params object", allow(bound("v", "r", hNil)), map[string]any{"verb": "v", "resource": "r"}},
		{"allow false", map[string]any{"allow": false, "operation": bound("v", "r", hEmpty)}, good},
		{"operation not an object", allow(map[string]any{"params_digest": hNil}), "notamap"},
		{"no bound operation", map[string]any{"allow": true}, good},
	}
	for _, c := range cases {
		if SandboxIsAuthorizedFor(c.res, c.op) {
			t.Fatalf("%s must not be authorized", c.name)
		}
	}
}

func TestSbxKillPolicyShapeRefused(t *testing.T) {
	fs := map[string]any{"read": []any{}, "write": []any{}, "exec": []any{}}
	net := map[string]any{"proxy": nil, "hosts": []any{}}
	if _, err := SeccompProfile(map[string]any{"fs": fs, "net": net}); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]map[string]any{"no net": {"fs": fs}, "no fs": {"net": net}, "neither": {}} {
		if _, err := SeccompProfile(p); err == nil || err.Error() != "bad policy" {
			t.Fatalf("%s: seccomp err = %v", name, err)
		}
		if _, err := LandlockRuleset(p); err == nil || err.Error() != "bad policy" {
			t.Fatalf("%s: landlock err = %v", name, err)
		}
		if _, err := MacosProfile(p); err == nil || err.Error() != "bad policy" {
			t.Fatalf("%s: macos err = %v", name, err)
		}
	}
}

func TestSbxKillRuntimeClaims(t *testing.T) {
	seed := sbxTestSeed("kill-lane8")
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(over map[string]any) map[string]any {
		c := map[string]any{"class": "os_confined", "passport_digest": "pd", "evidence_digest": "ev", "iat": float64(0), "exp": float64(100)}
		for k, v := range over {
			c[k] = v
		}
		out, err := SignRuntimeClaim(seed, kp.Public, c)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	trust := func(evidence []any) map[string]any {
		return map[string]any{"pinnedAttestors": []any{kp.Public}, "passportDigest": "pd", "verifiedEvidenceDigests": evidence, "now": float64(5)}
	}
	ev := []any{"ev"}
	if got := SandboxVerifiedRuntimeClass(sign(nil), trust(ev)); got != "os_confined" {
		t.Fatalf("a valid claim with iat 0 proves its class, got %q", got)
	}
	if got := SandboxVerifiedRuntimeClass(sign(map[string]any{"v": float64(2)}), trust(ev)); got != "none" {
		t.Fatalf("a claim of another version proves nothing, got %q", got)
	}
	if got := SandboxVerifiedRuntimeClass(sign(map[string]any{"class": "bogus"}), trust(ev)); got != "none" {
		t.Fatalf("an unknown class proves nothing, got %q", got)
	}
	if got := SandboxVerifiedRuntimeClass(sign(nil), trust([]any{})); got != "none" {
		t.Fatalf("evidence nobody verified proves nothing, got %q", got)
	}
	if _, err := SignRuntimeClaim(seed, kp.Public, map[string]any{"class": sbxKillLoneSurrogate}); err == nil {
		t.Fatal("a claim outside the canonical profile cannot be signed")
	}
}

func TestSbxKillHandleMintRefusals(t *testing.T) {
	exec := map[string]HandleExecutor{"v": func(map[string]any) ([]byte, error) { return []byte("ok"), nil }}
	tbl := sbxKillTable(exec)
	res, op := sbxKillAuth(t, "v", map[string]any{"q": "1"})
	denied := map[string]any{"allow": false, "operation": res["operation"]}
	if n, err := tbl.Mint(denied, op, map[string]any{}); n != 0 || err == nil {
		t.Fatalf("an unauthorized mint returns no handle: %d %v", n, err)
	}
	if n, err := tbl.Mint(res, op, map[string]any{"uses": "x"}); n != 0 || err == nil || err.Error() != "bad uses" {
		t.Fatalf("a non-numeric uses is refused: %d %v", n, err)
	}
	if n, err := tbl.Mint(res, op, map[string]any{"expiresAt": "x"}); n != 0 || err == nil || err.Error() != "bad expiresAt" {
		t.Fatalf("a non-numeric expiry is refused: %d %v", n, err)
	}
	if tbl.Size() != 0 {
		t.Fatalf("a refused mint leaves no slot, got %d", tbl.Size())
	}
	h, err := tbl.Mint(res, op, map[string]any{})
	if err != nil || h != 1 {
		t.Fatalf("mint = %d %v", h, err)
	}
	if n, err := tbl.Attenuate(h, map[string]any{"uses": "x"}); n != 0 || err == nil || err.Error() != "bad uses" {
		t.Fatalf("a non-numeric attenuation is refused: %d %v", n, err)
	}
}

func TestSbxKillHandleDefaultsToOneUse(t *testing.T) {
	exec := map[string]HandleExecutor{"v": func(map[string]any) ([]byte, error) { return []byte("ok"), nil }}
	tbl := sbxKillTable(exec)
	res, op := sbxKillAuth(t, "v", map[string]any{"q": "1"})
	h, err := tbl.Mint(res, op, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := tbl.Use(h)
	if err != nil || first["ok"] != true {
		t.Fatalf("first use = %v %v", first, err)
	}
	second, err := tbl.Use(h)
	if err != nil || second["ok"] != false || second["reason"] != "spent" {
		t.Fatalf("a handle has one use by default, got %v %v", second, err)
	}
}

func TestSbxKillHandleCopiesOperation(t *testing.T) {
	exec := map[string]HandleExecutor{"m": func(o map[string]any) ([]byte, error) {
		o["verb"] = "hacked"
		o["params"].(map[string]any)["q"] = "changed"
		return []byte("x"), nil
	}}
	tbl := sbxKillTable(exec)
	params := map[string]any{"q": "1"}
	res, op := sbxKillAuth(t, "m", params)
	h, err := tbl.Mint(res, op, nil)
	if err != nil {
		t.Fatal(err)
	}
	params["q"] = "caller"
	if got := tbl.slots[0].op["params"].(map[string]any)["q"]; got != "1" {
		t.Fatalf("the slot keeps its own copy of the params, got %v", got)
	}
	if r, err := tbl.Use(h); err != nil || r["ok"] != true {
		t.Fatalf("use = %v %v", r, err)
	}
	if got := tbl.slots[0].op["verb"]; got != "m" {
		t.Fatalf("the executor works on a copy: verb is now %v", got)
	}
	if got := tbl.slots[0].op["params"].(map[string]any)["q"]; got != "1" {
		t.Fatalf("the executor works on a copy: params are now %v", got)
	}
}

func TestSbxKillHandleExecutorFailureReasons(t *testing.T) {
	exec := map[string]HandleExecutor{
		"e1": func(map[string]any) ([]byte, error) { return []byte("x"), errors.New("boom") },
		"e2": func(map[string]any) ([]byte, error) { return nil, nil },
	}
	for _, verb := range []string{"e1", "e2"} {
		tbl := sbxKillTable(exec)
		res, op := sbxKillAuth(t, verb, map[string]any{"q": "1"})
		h, err := tbl.Mint(res, op, nil)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tbl.Use(h)
		if err != nil || r["ok"] != false || r["reason"] != "executor_error" {
			t.Fatalf("%s: a failing executor is an executor_error, got %v %v", verb, r, err)
		}
	}
}

func TestSbxKillHandleReceiptFailureSurfaces(t *testing.T) {
	// an operation whose verb cannot be canonicalized: the receipt of a refused use cannot be written
	tbl := sbxKillTable(nil)
	res, op := sbxKillAuth(t, sbxKillLoneSurrogate, map[string]any{"q": "1"})
	h, err := tbl.Mint(res, op, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := tbl.Use(h); err == nil || r != nil {
		t.Fatalf("a receipt that cannot be written is an error, got %v %v", r, err)
	}
	// a clock that cannot be canonicalized: the receipt of an unknown handle cannot be written
	log := NewSandboxReceiptLog(func() float64 { return 1e20 }, nil)
	tbl = NewHandleTable("none", log, nil, func() float64 { return 1 })
	if r, err := tbl.Use(5); err == nil || r != nil {
		t.Fatalf("a receipt that cannot be written is an error, got %v %v", r, err)
	}
}

func sbxKillEgressTemplate(extra map[string]any) map[string]any {
	t := map[string]any{"method": "GET", "scheme": "https", "host": "example.com", "path": "/x"}
	for k, v := range extra {
		t[k] = v
	}
	return t
}

func TestSbxKillEgressAdmitRefusals(t *testing.T) {
	res, op := sbxKillAuth(t, "http.get", map[string]any{"q": "1"})
	admit := func(tv any, opts map[string]any) error {
		return NewEgressPolicy(func() float64 { return 1 }).Admit(res, op, func(any) any { return tv }, opts)
	}
	if err := admit(nil, nil); err == nil || err.Error() != "no_egress_for_operation" {
		t.Fatalf("no template is no_egress_for_operation, got %v", err)
	}
	if err := admit(map[string]any{"method": "GET", "scheme": "https", "host": "example.com"}, nil); err == nil || err.Error() != "t.path.startsWith is not a function" {
		t.Fatalf("a template without a path is refused as the reference refuses it, got %v", err)
	}
	if err := admit(sbxKillEgressTemplate(nil), map[string]any{"uses": "x"}); err == nil || err.Error() != "bad uses" {
		t.Fatalf("a non-numeric uses is refused, got %v", err)
	}
	if err := admit(sbxKillEgressTemplate(nil), map[string]any{"expiresAt": "x"}); err == nil || err.Error() != "bad expiresAt" {
		t.Fatalf("a non-numeric expiry is refused, got %v", err)
	}
}

func TestSbxKillEgressDefaultClock(t *testing.T) {
	p := NewEgressPolicy(nil)
	egressTestAdmit(t, p, sbxKillEgressTemplate(nil))
	got := p.Claim("GET", "https://example.com/x", nil)
	if got["allow"] != true {
		t.Fatalf("an admitted request is allowed on the wall clock, got %v", got)
	}
}

func TestSbxKillEgressIPv6Literal(t *testing.T) {
	p := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, map[string]any{"method": "GET", "scheme": "http", "host": "::1", "port": float64(8080), "path": "/"})
	if got := p.Claim("GET", "http://[::1]:8080/", nil); got["allow"] != true {
		t.Fatalf("a bracketed IPv6 host is read without its brackets, got %v", got)
	}
}

func TestSbxKillEgressNonStringQueryNeverMatches(t *testing.T) {
	p := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, sbxKillEgressTemplate(map[string]any{"query": float64(5)}))
	got := p.Claim("GET", "https://example.com/x", nil)
	if got["allow"] != false || got["reason"] != "query_mismatch" {
		t.Fatalf("a non-string query template matches no request, got %v", got)
	}
}

func TestSbxKillEgressBodyMismatchTriesTheNextAdmission(t *testing.T) {
	p := NewEgressPolicy(func() float64 { return 1 })
	body := []byte("payload")
	good := b64.EncodeToString(sha(body))
	other := b64.EncodeToString(sha([]byte("other")))
	egressTestAdmit(t, p, sbxKillEgressTemplate(map[string]any{"method": "POST", "body_sha256": other}))
	egressTestAdmit(t, p, sbxKillEgressTemplate(map[string]any{"method": "POST", "body_sha256": good}))
	if got := p.Claim("POST", "https://example.com/x", body); got["allow"] != true {
		t.Fatalf("a body that matches a later admission is allowed, got %v", got)
	}
}

func TestSbxKillPrivateAddresses(t *testing.T) {
	cases := []struct {
		ip      string
		private bool
	}{
		{"1:0:0:0:0:ffff:808:808", true},
		{"0:1:0:0:0:ffff:808:808", true},
		{"0:0:1:0:0:ffff:808:808", true},
		{"0:0:0:1:0:ffff:808:808", true},
		{"0:0:0:0:1:ffff:808:808", true},
		{"::ffff:8.8.8.8", false},
		{"::8.8.8.8", false},
		{"::ffff:172.16.0.1", true},
		{"64:ff9b::808:808", false},
		{"64:ff9b::a00:1", true},
		{"64:ff9b::1:0:808:808", true},
		{"64:ff9b:0:1::808:808", true},
	}
	for _, c := range cases {
		if got := IsPrivateAddress(c.ip); got != c.private {
			t.Fatalf("IsPrivateAddress(%s) = %v, want %v", c.ip, got, c.private)
		}
	}
}

func TestSbxKillTrustFromAttestation(t *testing.T) {
	doc := map[string]any{"k": "v"}
	want, err := HashCanonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	verdict := func(ok, bound bool) AttestationHardwareVerifier {
		return AttestationHardwareFunc(func(map[string]any, map[string]any, int64, ExpectedAttestationBinding) HardwareResult {
			return HardwareResult{OK: ok, Bound: bound}
		})
	}
	digests := func(d map[string]any, v AttestationHardwareVerifier) []any {
		tr := SandboxTrustFromAttestation(d, nil, v, ExpectedAttestationBinding{}, 5, []string{"pin"}, "pd")
		return tr["verifiedEvidenceDigests"].([]any)
	}
	if got := digests(doc, verdict(true, true)); len(got) != 1 || got[0] != want {
		t.Fatalf("a verified and bound document is admitted by digest, got %v", got)
	}
	tr := SandboxTrustFromAttestation(doc, nil, verdict(true, true), ExpectedAttestationBinding{}, 5, []string{"pin"}, "pd")
	if pins := tr["pinnedAttestors"].([]any); len(pins) != 1 || pins[0] != "pin" || tr["passportDigest"] != "pd" {
		t.Fatalf("the trust carries the pins and the passport digest, got %v", tr)
	}
	if got := digests(doc, verdict(true, false)); len(got) != 0 {
		t.Fatalf("an unbound answer admits nothing, got %v", got)
	}
	if got := digests(doc, verdict(false, true)); len(got) != 0 {
		t.Fatalf("a failed answer admits nothing, got %v", got)
	}
	if got := digests(doc, nil); len(got) != 0 {
		t.Fatalf("no verifier admits nothing, got %v", got)
	}
	panicking := AttestationHardwareFunc(func(map[string]any, map[string]any, int64, ExpectedAttestationBinding) HardwareResult {
		panic("verifier crashed")
	})
	if got := digests(doc, panicking); len(got) != 0 {
		t.Fatalf("a crashing verifier admits nothing, got %v", got)
	}
	if got := digests(map[string]any{"k": sbxKillLoneSurrogate}, verdict(true, true)); len(got) != 0 {
		t.Fatalf("a document that cannot be digested admits nothing, got %v", got)
	}
}
