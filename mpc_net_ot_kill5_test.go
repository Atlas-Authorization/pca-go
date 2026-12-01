package pca

import (
	"strings"
	"testing"
	"time"
)

func TestP7xOtSenderRefusesABadRPoint(t *testing.T) {
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-R", []any{"x"})
	res, err := MpcRunOtSender(m, 1, "ec", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	a := mpcmWantAbort(t, err, "malformed", 1)
	if !strings.Contains(a.Error(), "round 'ot-R': bad point") {
		t.Fatalf("detail: %s", a.Error())
	}
}

func TestP7xOtReceiverRefusesAMalformedSMessage(t *testing.T) {
	for _, c := range []struct {
		name string
		msg  any
		want string
	}{
		{"not an object", "x", "round 'ot-S': bad S message"},
		{"no points", map[string]any{}, "round 'ot-S': bad point"},
	} {
		m := n3wMesh(0, 1)
		n3wFeed(m, 1, "ot-S", c.msg)
		res, err := MpcRunOtReceiver(m, 1, "ec", 1)
		if res != nil {
			t.Fatalf("%s: got %+v", c.name, res)
		}
		a := mpcmWantAbort(t, err, "malformed", 1)
		if !strings.Contains(a.Error(), c.want) {
			t.Fatalf("%s: detail %s", c.name, a.Error())
		}
	}
}

func TestP7xOtLweReceiverRefusesBadCiphertexts(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: n3wOkReceive, recover: func(any, [][2][]byte) ([][]byte, error) { return [][]byte{{1}}, nil }})
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-ct", "x")
	res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	a := mpcmWantAbort(t, err, "malformed", 1)
	if !strings.Contains(a.Error(), "round 'ot-ct': bad ciphertext array") {
		t.Fatalf("detail: %s", a.Error())
	}
}

// A completed sender run finishes the mesh.
func TestP7xOtLweSenderFinishesTheMesh(t *testing.T) {
	n3wInstall(t, n3wLwe{send: n3wOkSend})
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
	n3wFeed(m, 1, "ot-verify", map[string]any{"choices": []any{0.0}, "padHashes": []any{mpcOtSha(n3wPads[0][0])}})
	res, err := MpcRunOtSender(m, 1, "lwe", 1)
	if err != nil || res == nil || !res.Matched {
		t.Fatalf("got %+v %v", res, err)
	}
	m.mu.Lock()
	fin := m.finished
	m.mu.Unlock()
	if !fin {
		t.Fatal("the mesh was not finished")
	}
}

// The reported time is the elapsed microseconds divided by exactly 1000.
func TestP7xOtTimingDividesByOneThousand(t *testing.T) {
	old := mpcOtSince
	defer func() { mpcOtSince = old }()
	mpcOtSince = func(time.Time) time.Duration { return 5 * time.Millisecond }

	n3wInstall(t, n3wLwe{send: n3wOkSend, receive: n3wOkReceive, recover: func(any, [][2][]byte) ([][]byte, error) { return [][]byte{{1}}, nil }})
	ms := n3wMesh(0, 1)
	n3wFeed(ms, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
	n3wFeed(ms, 1, "ot-verify", map[string]any{"choices": []any{0.0}, "padHashes": []any{mpcOtSha(n3wPads[0][0])}})
	sres, err := MpcRunOtSender(ms, 1, "lwe", 1)
	if err != nil || sres == nil || sres.Ms != 5 {
		t.Fatalf("sender: %+v %v", sres, err)
	}

	mr := n3wMesh(0, 1)
	n3wFeed(mr, 1, "ot-ct", []any{[]any{"AAAA", "AAAA"}})
	n3wFeed(mr, 1, "ot-done", map[string]any{"matched": true})
	rres, err := MpcRunOtReceiver(mr, 1, "lwe", 1)
	if err != nil || rres == nil || rres.Ms != 5 {
		t.Fatalf("receiver: %+v %v", rres, err)
	}
}
