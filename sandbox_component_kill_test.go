package pca

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSandboxBadFuelBounds(t *testing.T) {
	for _, c := range []struct {
		fuel int64
		want bool
	}{{0, true}, {1, false}, {2, false}, {1<<53 - 1, false}, {1 << 53, true}} {
		if got := SandboxBadFuel(c.fuel); got != c.want {
			t.Errorf("fuel %d: got %v", c.fuel, got)
		}
	}
}

func TestSandboxMemoryLimitsEncodings(t *testing.T) {
	mod := func(payload ...byte) []byte {
		b := append([]byte("\x00asm\x01\x00\x00\x00"), 5, byte(len(payload)))
		return append(b, payload...)
	}
	for _, c := range []struct {
		name    string
		payload []byte
		want    *SandboxMemoryInfo
		ok      bool
	}{
		{"two-byte min", []byte{1, 0, 0xAC, 0x02}, &SandboxMemoryInfo{Count: 1, Min: 300}, true},
		{"flag 0", []byte{1, 0, 5}, &SandboxMemoryInfo{Count: 1, Min: 5}, true},
		{"shared with max", []byte{1, 3, 1, 2}, &SandboxMemoryInfo{Count: 1, Min: 1, Max: 2, HasMax: true, Shared: true}, true},
		{"flag above 3", []byte{1, 4}, &SandboxMemoryInfo{Count: 1, Min: math.MaxInt64, Shared: true}, true},
		{"no flag byte", []byte{1}, nil, false},
	} {
		got, ok := SandboxMemoryLimits(mod(c.payload...))
		if ok != c.ok || (c.want == nil) != (got == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s: got %+v %v", c.name, got, ok)
		}
	}
}

func TestComponentShortTimeoutIsHonoured(t *testing.T) {
	host, pin := fakeHostFile(t)
	table, _ := compTable(t, nil)
	t0 := time.Now()
	r := RunComponent(table, []byte("hang"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin, TimeoutMs: 1})
	if r.OK || r.Reason != "timeout" || time.Since(t0) > 5*time.Second {
		t.Fatalf("got %+v after %v", r, time.Since(t0))
	}
}

// scriptHost writes a shell script as the pinned host (not on Windows).
func scriptHost(t *testing.T, body string) (string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a shell script is no executable on Windows")
	}
	p := filepath.Join(t.TempDir(), "host")
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p, shaHex([]byte(body))
}

func TestComponentHostThatCannotStart(t *testing.T) {
	host, pin := scriptHost(t, "not an executable file\n")
	table, _ := compTable(t, nil)
	if r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin}); r.Reason != "host_unavailable" {
		t.Fatalf("got %+v", r)
	}
}

func TestComponentMissingHandleIsUnknown(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"op\":\"verb\"}'\nread r\ncase \"$r\" in\n*err*) echo '{\"done\":1}' ;;\n*) echo '{\"done\":2}' ;;\nesac\n")
	table, _ := compTable(t, map[string]HandleExecutor{"fetch": func(map[string]any) ([]byte, error) { return []byte{1}, nil }}, "fetch")
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 1 {
		t.Fatalf("a request without a handle must not name handle 1: %+v", r)
	}
}

func TestComponentResultAtTheLimitIsAccepted(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"op\":\"invoke\",\"h\":1}'\nread r\ncase \"$r\" in\n*ok*) echo '{\"done\":1}' ;;\n*) echo '{\"done\":2}' ;;\nesac\n")
	table, _ := compTable(t, map[string]HandleExecutor{"fetch": func(map[string]any) ([]byte, error) { return []byte{3, 4, 5}, nil }}, "fetch")
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin, MaxResultBytes: 3})
	if !r.OK || r.Value != 1 {
		t.Fatalf("a result of exactly the limit was refused: %+v", r)
	}
}

func TestComponentReadsALongHostLine(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\nhead -c 1500000 /dev/zero | tr '\\000' ' '\necho '{\"done\":5}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 5 {
		t.Fatalf("got %+v", r)
	}
}
