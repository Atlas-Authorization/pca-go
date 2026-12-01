package pca

import "testing"

func TestM6xSandboxMemoryLimitsSevenByteHeaderIsUnparseable(t *testing.T) {
	if in, ok := SandboxMemoryLimits([]byte("\x00asm\x01\x00\x00")); in != nil || ok {
		t.Fatalf("a seven-byte header is shorter than the eight-byte preamble: %v %v", in, ok)
	}
}

// The staged host binary is private to its owner (mode 0700): no group or other permission bits.
func TestM6xComponentStagedHostIsOwnerOnly(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\ncase \"$(ls -l \"$0\")\" in\n-rwx------*) echo '{\"done\":1}' ;;\n*) echo '{\"done\":2}' ;;\nesac\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 1 {
		t.Fatalf("the staged host must be mode 0700: %+v", r)
	}
}
