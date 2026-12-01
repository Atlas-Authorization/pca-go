package pca

import (
	"errors"
	"math"
	"testing"
)

// n1zMod is a module with one section: id, a declared size byte, and the bytes that follow.
func n1zMod(sid, size byte, rest ...byte) []byte {
	return append(append([]byte("\x00asm\x01\x00\x00\x00"), sid, size), rest...)
}

func TestN1zSandboxMemoryLimitsMalformed(t *testing.T) {
	for _, c := range []struct {
		name string
		mod  []byte
		want *SandboxMemoryInfo
		ok   bool
	}{
		{"size LEB truncated by the end of the module", n1zMod(1, 0x80), nil, false},
		{"section larger than the module", n1zMod(1, 10, 0, 0), nil, false},
		{"section exactly filling the module", n1zMod(1, 2, 0, 0), nil, true},
		{"memory section without a count", n1zMod(5, 0), nil, false},
		{"zero memories", n1zMod(5, 1, 0), nil, true},
		{"flag without a minimum", n1zMod(5, 2, 1, 0), nil, false},
		{"limits flag with no maximum", n1zMod(5, 3, 1, 1, 5), nil, false},
		{"a LEB of six bytes", n1zMod(5, 8, 1, 0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01), nil, false},
		{"a LEB of five continuation bytes", n1zMod(5, 7, 1, 0, 0x80, 0x80, 0x80, 0x80, 0x80), nil, false},
		{"a five-byte LEB is read", n1zMod(5, 7, 1, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0x07), &SandboxMemoryInfo{Count: 1, Min: 1<<31 - 1}, true},
	} {
		got, ok := SandboxMemoryLimits(c.mod)
		if ok != c.ok || (c.want == nil) != (got == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s: got %+v %v", c.name, got, ok)
		}
	}
}

func TestN1zComponentTimeoutIsMilliseconds(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\nsleep 1\necho '{\"done\":3}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin, TimeoutMs: 20000})
	if !r.OK || r.Value != 3 {
		t.Fatalf("a 20 s budget must outlast a 1 s host: %+v", r)
	}
}

func TestN1zComponentDefaultResultLimitIsOneMiB(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"op\":\"invoke\",\"h\":1}'\nread r\ncase \"$r\" in\n*-3*) echo '{\"done\":1}' ;;\n*) echo '{\"done\":2}' ;;\nesac\n")
	table, _ := compTable(t, map[string]HandleExecutor{"fetch": func(map[string]any) ([]byte, error) { return make([]byte, 1<<20+1), nil }}, "fetch")
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 1 {
		t.Fatalf("a result of 1 MiB + 1 byte must be out_too_small (-3): %+v", r)
	}
}

func TestN1zComponentReplyLineCapIs64MiB(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\nprintf '{\"done\":9,\"pad\":\"'\n/usr/bin/head -c 68157440 /dev/zero | /usr/bin/tr '\\000' 'a'\necho '\"}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if r.OK || r.Reason != "host_protocol" {
		t.Fatalf("a 65 MiB line is cut at 64 MiB and no longer parses: %+v", r)
	}
}

func TestN1zComponentUnknownOpIsProtocolError(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"op\":\"bogus\"}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if r.OK || r.Reason != "host_protocol" {
		t.Fatalf("got %+v", r)
	}
}

func TestN1zComponentInvokeErrorCodes(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"op\":\"invoke\",\"h\":1}'\nread a\necho '{\"op\":\"invoke\",\"h\":99}'\nread b\ncase \"$a$b\" in\n*'\"err\":-5'*'\"err\":-1'*) echo '{\"done\":1}' ;;\n*) echo '{\"done\":2}' ;;\nesac\n")
	table, _ := compTable(t, map[string]HandleExecutor{"fetch": func(map[string]any) ([]byte, error) { return nil, errors.New("boom") }}, "fetch")
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 1 {
		t.Fatalf("an executor error is -5 and an unknown handle -1: %+v", r)
	}
}

func TestN1zComponentInvokeLogFailureIsExecutorError(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"op\":\"invoke\",\"h\":1}'\nread r\ncase \"$r\" in\n*'\"err\":-5'*) echo '{\"done\":1}' ;;\n*) echo '{\"done\":2}' ;;\nesac\n")
	bad := false
	log := NewSandboxReceiptLog(func() float64 {
		if bad {
			return math.NaN()
		}
		return 0
	}, nil)
	table := NewHandleTable("wasi_no_ambient", log, map[string]HandleExecutor{"fetch": func(map[string]any) ([]byte, error) { return []byte{1}, nil }}, func() float64 { return 0 })
	params := map[string]any{"url": "https://example.com/a"}
	d, _ := HashCanonical(params)
	op := map[string]any{"verb": "fetch", "resource": "r", "params": params}
	res := map[string]any{"allow": true, "operation": map[string]any{"verb": "fetch", "resource": "r", "params_digest": d, "id": "op1"}}
	if _, err := table.Mint(res, op, map[string]any{"uses": 5}); err != nil {
		t.Fatal(err)
	}
	bad = true // the receipt can no longer be appended
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 1 {
		t.Fatalf("a use that cannot be receipted is -5: %+v", r)
	}
}
