package pca

import (
	"strings"
	"testing"
)

func TestP1xNormalizeJSONKeepCopiesArrays(t *testing.T) {
	inner := map[string]any{"k": "v"}
	in := []any{1.0, inner}
	out, ok := normalizeJSONKeep(in).([]any)
	if !ok || len(out) != 2 {
		t.Fatalf("got %v", out)
	}
	out[0] = 9.0
	out[1].(map[string]any)["k"] = "changed"
	if in[0] != 1.0 || inner["k"] != "v" {
		t.Fatalf("the copy shares storage with the original: %v %v", in, inner)
	}
}

func TestP1xPolicyFromNeedsNetNeedMustBeIterable(t *testing.T) {
	if _, err := PolicyFromNeeds([]any{map[string]any{"net": 5.0}}, nil); err == nil || err.Error() != "not iterable" {
		t.Fatalf("got %v", err)
	}
}

func TestP1xPolicyListsMustBeStringLists(t *testing.T) {
	net := map[string]any{"proxy": nil, "hosts": []any{}}
	for _, k := range []string{"read", "write", "exec"} {
		fs := map[string]any{"read": []any{}, "write": []any{}, "exec": []any{}}
		fs[k] = 5.0
		if _, err := SeccompProfile(map[string]any{"fs": fs, "net": net}); err == nil || err.Error() != "bad policy" {
			t.Errorf("%s: %v", k, err)
		}
		fs[k] = []any{1.0}
		if _, err := SeccompProfile(map[string]any{"fs": fs, "net": net}); err == nil || err.Error() != "bad policy" {
			t.Errorf("%s list: %v", k, err)
		}
	}
}

func TestP1xConfineArgsRefusesABadPolicy(t *testing.T) {
	if got, err := ConfineArgs(map[string]any{}); err == nil || err.Error() != "bad policy" || got != nil {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestP1xAttenuateRefusals(t *testing.T) {
	tbl := sbxKillTable(map[string]HandleExecutor{})
	res, op := sbxKillAuth(t, "v", map[string]any{"q": "1"})
	h, err := tbl.Mint(res, op, map[string]any{"uses": 3.0, "expiresAt": 100.0})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := tbl.Attenuate(99.0, nil); n != 0 || err == nil || err.Error() != "unknown_handle" {
		t.Errorf("unknown handle: %d %v", n, err)
	}
	for name, narrower := range map[string]map[string]any{
		"fraction": {"uses": 1.5}, "more than the parent": {"uses": 4.0}, "negative": {"uses": -1.0},
		"later expiry": {"expiresAt": 101.0}, "bad expiry": {"expiresAt": "x"},
	} {
		if n, err := tbl.Attenuate(h, narrower); n != 0 || err == nil || err.Error() != "attenuate_widens" {
			t.Errorf("%s: %d %v", name, n, err)
		}
	}
	if tbl.Size() != 1 {
		t.Fatalf("a refused attenuation mints nothing: %d", tbl.Size())
	}
	if n, err := tbl.Attenuate(h, map[string]any{"uses": 3.0, "expiresAt": 100.0}); n != 2 || err != nil {
		t.Errorf("the whole parent may be handed down: %d %v", n, err)
	}
}

func TestP1xVerbOf(t *testing.T) {
	tbl := sbxKillTable(map[string]HandleExecutor{})
	res, op := sbxKillAuth(t, "v", map[string]any{"q": "1"})
	h, err := tbl.Mint(res, op, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := tbl.VerbOf(h); v != "v" || !ok {
		t.Errorf("known: %q %v", v, ok)
	}
	if v, ok := tbl.VerbOf(99.0); v != "" || ok {
		t.Errorf("unknown: %q %v", v, ok)
	}
}

func TestP1xEgressSchemeMustMatchTheTemplate(t *testing.T) {
	p := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, sbxKillEgressTemplate(nil))
	// same host, port 443 and path as the https template, but over http
	got := p.Claim("GET", "http://example.com:443/x", nil)
	if got["allow"] != false || got["reason"] != "no_admission" {
		t.Fatalf("got %v", got)
	}
}

func TestP1xPrivateAddressZeroGroupsAreAllChecked(t *testing.T) {
	addr := strings.Join([]string{"0", "0", "1", "0", "0", "ffff", "808", "808"}, ":")
	if !IsPrivateAddress(addr) {
		t.Fatalf("%s is not an IPv4-mapped address and sits below the global range", addr)
	}
}
