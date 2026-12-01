package pca

import (
	"testing"
	"time"
)

func TestP6xSandboxMemoryLimitsRefusesABadPreamble(t *testing.T) {
	for name, b := range map[string][]byte{
		"first byte":   []byte("\x01asm\x01\x00\x00\x00"),
		"magic":        []byte("\x00asx\x01\x00\x00\x00"),
		"magic prefix": []byte("\x00bsm\x01\x00\x00\x00"),
	} {
		if in, ok := SandboxMemoryLimits(b); in != nil || ok {
			t.Errorf("%s: %v %v", name, in, ok)
		}
	}
	if in, ok := SandboxMemoryLimits([]byte("\x00asm\x01\x00\x00\x00")); in != nil || !ok {
		t.Fatalf("a bare preamble has no memory section: %v %v", in, ok)
	}
}

// The host closes its stdin before it asks, so every reply of ours fails with a broken pipe; the run must stop there rather than
// read on to the "done" line that follows.
func TestP6xComponentStopsWhenAReplyCannotBeWritten(t *testing.T) {
	for op, req := range map[string]string{"count": `{"op":"count"}`, "verb": `{"op":"verb","h":99}`, "invoke": `{"op":"invoke","h":99}`} {
		host, pin := scriptHost(t, "#!/bin/sh\nexec 0<&-\nsleep 1\necho '"+req+"'\necho '{\"done\":7}'\n")
		table, _ := compTable(t, nil)
		r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
		if r.OK || r.Reason != "host_exit" {
			t.Errorf("%s: %+v", op, r)
		}
	}
}

func TestP6xComponentReadsAFinalLineWithoutANewline(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\nprintf '{\"done\":3}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 3 {
		t.Fatalf("a complete JSON line ended by the end of the stream is still a reply: %+v", r)
	}
}

func TestP6xComponentBlankLineIsAProtocolError(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho\necho '{\"done\":3}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if r.OK || r.Reason != "host_protocol" {
		t.Fatalf("a blank line that is not the end of the stream is not JSON: %+v", r)
	}
}

func TestP6xComponentKillsTheHostOnceItHasAnswered(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\necho '{\"done\":3}'\nsleep 20\n")
	table, _ := compTable(t, nil)
	t0 := time.Now()
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 3 {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(t0); d > 10*time.Second {
		t.Fatalf("the host that is still running after it answered must be killed, not waited for: %v", d)
	}
}

func TestP6xComponentDoneValueKeepsExactIntegersAndReadsExponents(t *testing.T) {
	for body, want := range map[string]int64{`{"done":9007199254740993}`: 9007199254740993, `{"done":1e3}`: 1000, `{"done":7}`: 7} {
		host, pin := scriptHost(t, "#!/bin/sh\necho '"+body+"'\n")
		table, _ := compTable(t, nil)
		r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
		if !r.OK || r.Value != want {
			t.Errorf("%s: %+v, want %d", body, r, want)
		}
	}
}
