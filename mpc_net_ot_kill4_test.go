package pca

import (
	"strings"
	"testing"
)

// The LWE sender refuses every malformed receiver message with the same detail (each condition alone is enough).
func TestK9xOtLweSenderRefusesMalformedReceiverMessages(t *testing.T) {
	good := func() map[string]any { return n3wRecvMsg(n3wB64(32, 0)) }
	for _, c := range []struct {
		name string
		mut  func(m map[string]any)
	}{
		{"short rn", func(m map[string]any) { m["rn"] = n3wB64(31, 0) }},
		{"points of the wrong count", func(m map[string]any) { m["points"] = []any{} }},
		{"rhos not a list", func(m map[string]any) { m["rhos"] = "x" }},
		{"rhos of the wrong count", func(m map[string]any) { m["rhos"] = []any{n3wB64(32, 0), n3wB64(32, 0)} }},
	} {
		n3wInstall(t, n3wLwe{send: n3wOkSend})
		msg := good()
		c.mut(msg)
		m := n3wMesh(0, 1)
		n3wFeed(m, 1, "ot-recv", msg)
		res, err := MpcRunOtSender(m, 1, "lwe", 1)
		if res != nil {
			t.Fatalf("%s: got %+v", c.name, res)
		}
		a := mpcmWantAbort(t, err, "malformed", 1)
		if !strings.Contains(a.Error(), "round 'ot-recv': bad receiver message") {
			t.Fatalf("%s: detail %s", c.name, a.Error())
		}
	}
}

// A failed send of the verify message is returned.
func TestK9xOtLweReceiverReturnsTheVerifySendFailure(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: n3wOkReceive, recover: func(any, [][2][]byte) ([][]byte, error) { return [][]byte{{1}}, nil }})
	m := n3wMesh(0, 1)
	n3wFailOnSend(m, "ot-verify")
	n3wFeed(m, 1, "ot-ct", []any{[]any{"AAAA", "AAAA"}})
	res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
	if res != nil || err == nil {
		t.Fatalf("got %+v %v", res, err)
	}
}

// A completed receiver run finishes the mesh.
func TestK9xOtLweReceiverFinishesTheMesh(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: n3wOkReceive, recover: func(any, [][2][]byte) ([][]byte, error) { return [][]byte{{1}}, nil }})
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-ct", []any{[]any{"AAAA", "AAAA"}})
	n3wFeed(m, 1, "ot-done", map[string]any{"matched": true})
	res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
	if err != nil || res == nil || !res.Matched || res.Role != "receiver" {
		t.Fatalf("got %+v %v", res, err)
	}
	m.mu.Lock()
	fin := m.finished
	m.mu.Unlock()
	if !fin {
		t.Fatalf("the mesh was not finished")
	}
}
