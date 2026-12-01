package pca

import (
	"math"
	"testing"
)

func TestN6wSbxIntRejectsNegativeInfinity(t *testing.T) {
	if got := sbxInt(math.Inf(-1), 7); got != 7 {
		t.Fatalf("got %d", got)
	}
	if got := sbxInt(math.Inf(1), 7); got != 7 {
		t.Fatalf("got %d", got)
	}
}

func TestN6wSbxNat(t *testing.T) {
	for name, tc := range map[string]struct {
		v  any
		ok bool
	}{
		"zero":        {float64(0), true},
		"one":         {float64(1), true},
		"max safe":    {float64(9007199254740991), true},
		"above safe":  {float64(9007199254740992), false},
		"negative":    {float64(-1), false},
		"negative 0":  {math.Copysign(0, -1), false},
		"fraction":    {1.5, false},
		"text":        {"x", false},
		"nil":         {nil, false},
		"infinity":    {math.Inf(1), false},
		"minus infty": {math.Inf(-1), false},
	} {
		if _, ok := sbxNat(tc.v); ok != tc.ok {
			t.Errorf("%s: ok = %v", name, ok)
		}
	}
}

func TestN6wSbxCheckPathRefusalReturnsEmpty(t *testing.T) {
	p, err := sbxCheckPath("relative")
	if err == nil || err.Error() != "bad_path" || p != "" {
		t.Fatalf("%q %v", p, err)
	}
	if p, err = sbxCheckPath("/a/../b"); err == nil || p != "" {
		t.Fatalf("%q %v", p, err)
	}
}

func TestN6wReceiptLogDefaultsToTheWallClock(t *testing.T) {
	log := NewSandboxReceiptLog(nil, nil)
	if _, err := log.Append("none", map[string]any{"kind": "x"}); err != nil || len(log.Entries) != 1 {
		t.Fatalf("%v %d", err, len(log.Entries))
	}
}

func TestN6wHandleUsesMustBePositive(t *testing.T) {
	exec := map[string]HandleExecutor{"v": func(map[string]any) ([]byte, error) { return []byte("ok"), nil }}
	tbl := sbxKillTable(exec)
	res, op := sbxKillAuth(t, "v", map[string]any{"q": "1"})
	for _, u := range []float64{0, 1.5, 2_000_000, math.Inf(-1)} {
		if n, err := tbl.Mint(res, op, map[string]any{"uses": u}); n != 0 || err == nil || err.Error() != "bad_uses" {
			t.Errorf("mint uses %v: %d %v", u, n, err)
		}
	}
	h, err := tbl.Mint(res, op, map[string]any{"uses": float64(2)})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := tbl.Attenuate(h, map[string]any{"uses": float64(0)}); n != 0 || err == nil || err.Error() != "attenuate_widens" {
		t.Errorf("attenuate by zero: %d %v", n, err)
	}
}

func TestN6wEgressTemplateSchemeRefused(t *testing.T) {
	res, op := sbxKillAuth(t, "http.get", map[string]any{"q": "1"})
	tv := sbxKillEgressTemplate(map[string]any{"scheme": "ftp", "port": float64(21)})
	err := NewEgressPolicy(func() float64 { return 1 }).Admit(res, op, func(any) any { return tv }, nil)
	if err == nil || err.Error() != "bad_template_scheme" {
		t.Fatalf("%v", err)
	}
}

func TestN6wEgressAdmissionWithoutOperationID(t *testing.T) {
	res, op := sbxKillAuth(t, "http.get", map[string]any{"q": "1"})
	delete(res["operation"].(map[string]any), "id")
	p := NewEgressPolicy(func() float64 { return 1 })
	tv := sbxKillEgressTemplate(nil)
	if err := p.Admit(res, op, func(any) any { return tv }, nil); err != nil {
		t.Fatal(err)
	}
	if got := p.admissions[0].opID; got != "" {
		t.Fatalf("an admission without an operation id carries an empty one, got %#v", got)
	}
}

func TestN6wEgressClaimSkipsMismatchedAdmissions(t *testing.T) {
	url := "https://example.com/x"
	p := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, sbxKillEgressTemplate(map[string]any{"method": "POST"}))
	egressTestAdmit(t, p, sbxKillEgressTemplate(nil))
	if got := p.Claim("GET", url, nil); got["allow"] != true {
		t.Fatalf("a later admission of the right method is found, got %v", got)
	}
	other := b64.EncodeToString(sha([]byte("other")))
	p = NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, sbxKillEgressTemplate(map[string]any{"body_sha256": other}))
	egressTestAdmit(t, p, sbxKillEgressTemplate(nil))
	if got := p.Claim("GET", url, nil); got["allow"] != true {
		t.Fatalf("an empty body skips an admission pinned to another body, got %v", got)
	}
}

func TestN6wEgressOneByteBodyNeedsAPinnedHash(t *testing.T) {
	p := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, sbxKillEgressTemplate(map[string]any{"method": "POST"}))
	got := p.Claim("POST", "https://example.com/x", []byte("x"))
	if got["allow"] != false || got["reason"] != "body_mismatch" {
		t.Fatalf("%v", got)
	}
}

func TestN6wPrivateAddressesMappedV4(t *testing.T) {
	for ip, want := range map[string]bool{
		"::ffff:808:a01": false,
		"::ffff:a00:808": true,
		"64:ff9b::808:a01": false,
		"64:ff9b::a00:808": true,
	} {
		if got := IsPrivateAddress(ip); got != want {
			t.Errorf("IsPrivateAddress(%s) = %v, want %v", ip, got, want)
		}
	}
}
