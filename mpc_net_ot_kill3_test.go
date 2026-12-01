package pca

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func n3wB64(n int, v byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{v}, n)) }

func n3wRecvMsg(rho string) map[string]any {
	return map[string]any{"rn": n3wB64(32, 0), "points": []any{[]any{n3wB64(1, 1), n3wB64(1, 2)}}, "rhos": []any{rho}}
}

var n3wPads = [][2][]byte{{bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)}}

type n3wLwe struct {
	send    func() ([][2][]byte, [][2][]byte, error)
	receive func(choices []int) ([]byte, [][2][]byte, [][]byte, any, error)
	recover func(state any, cts [][2][]byte) ([][]byte, error)
}

func (l n3wLwe) Receive(choices []int) ([]byte, [][2][]byte, [][]byte, any, error) {
	return l.receive(choices)
}

func (l n3wLwe) SendRandom(rn []byte, points [][2][]byte, rhos [][]byte) ([][2][]byte, [][2][]byte, error) {
	return l.send()
}

func (l n3wLwe) RecoverRandom(state any, cts [][2][]byte) ([][]byte, error) {
	return l.recover(state, cts)
}

func n3wOkSend() ([][2][]byte, [][2][]byte, error) { return n3wPads, n3wPads, nil }

func n3wOkReceive(choices []int) ([]byte, [][2][]byte, [][]byte, any, error) {
	return make([]byte, 32), [][2][]byte{{{1}, {2}}}, [][]byte{make([]byte, 32)}, nil, nil
}

func n3wInstall(t *testing.T, impl MpcLweOt) {
	t.Helper()
	MpcRegisterLweOt(impl)
	t.Cleanup(func() { MpcRegisterLweOt(nil) })
}

func n3wWantErrContains(t *testing.T, res *MpcOtNetResult, err error, sub string) {
	t.Helper()
	if res != nil || err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want an error containing %q, got %+v %v", sub, res, err)
	}
}

func TestN3wOtSenderRefusesAnInvalidBinding(t *testing.T) {
	res, err := MpcRunOtSender(n3wMesh(-1, 1), 1, "ec", 1)
	n3wWantErrContains(t, res, err, "senderIndex must be a uint32")
}

func TestN3wOtSenderWaitsForASlowPeer(t *testing.T) {
	m := n3wMesh(0, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		n3wFeed(m, 1, "ot-R", []any{})
	}()
	res, err := MpcRunOtSender(m, 1, "ec", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	a := mpcmWantAbort(t, err, "malformed", 1)
	if !strings.Contains(a.Error(), "bad R array") {
		t.Fatalf("detail: %s", a.Error())
	}
}

func TestN3wOtSenderReturnsTheDisconnectWhileAwaitingR(t *testing.T) {
	m := n3wMesh(0, 1)
	n3wCloseLink(m, 1)
	res, err := MpcRunOtSender(m, 1, "ec", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	mpcmWantAbort(t, err, "disconnect", 1)
}

func TestN3wOtLweSenderReturnsTheDisconnectWhileAwaitingTheReceiverMessage(t *testing.T) {
	n3wInstall(t, n3wLwe{send: n3wOkSend})
	m := n3wMesh(0, 1)
	n3wCloseLink(m, 1)
	res, err := MpcRunOtSender(m, 1, "lwe", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	mpcmWantAbort(t, err, "disconnect", 1)
}

func TestN3wOtLweSenderRefusesAShortRho(t *testing.T) {
	n3wInstall(t, n3wLwe{send: n3wOkSend})
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(31, 0)))
	res, err := MpcRunOtSender(m, 1, "lwe", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	a := mpcmWantAbort(t, err, "malformed", 1)
	if !strings.Contains(a.Error(), "round 'ot-recv': bad length") {
		t.Fatalf("detail: %s", a.Error())
	}
}

func TestN3wOtLweSenderRefusesBadLibraryOutput(t *testing.T) {
	for _, c := range []struct {
		name string
		send func() ([][2][]byte, [][2][]byte, error)
		want string
	}{
		{"error", func() ([][2][]byte, [][2][]byte, error) { return n3wPads, n3wPads, errors.New("boom") }, "lwe sender: boom"},
		{"no pads", func() ([][2][]byte, [][2][]byte, error) { return n3wPads, nil, nil }, "lwe sender: bad sender output"},
		{"no ciphertexts", func() ([][2][]byte, [][2][]byte, error) { return nil, n3wPads, nil }, "lwe sender: bad sender output"},
	} {
		n3wInstall(t, n3wLwe{send: c.send})
		m := n3wMesh(0, 1)
		n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
		res, err := MpcRunOtSender(m, 1, "lwe", 1)
		if res != nil {
			t.Fatalf("%s: got %+v", c.name, res)
		}
		a := mpcmWantAbort(t, err, "malformed", 1)
		if !strings.Contains(a.Error(), c.want) {
			t.Fatalf("%s: detail %s", c.name, a.Error())
		}
	}
}

func TestN3wOtLweSenderReturnsASendFailure(t *testing.T) {
	n3wInstall(t, n3wLwe{send: n3wOkSend})
	m := n3wMesh(0, 1)
	n3wFailOnSend(m, "ot-ct")
	n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
	res, err := MpcRunOtSender(m, 1, "lwe", 1)
	if res != nil || err == nil {
		t.Fatalf("got %+v %v", res, err)
	}
	var a *MpcNetAbort
	if !errors.As(err, &a) || a.Kind != "local" {
		t.Fatalf("got %v", err)
	}
}

func TestN3wOtLweSenderReturnsTheDisconnectWhileAwaitingTheVerifyMessage(t *testing.T) {
	n3wInstall(t, n3wLwe{send: n3wOkSend})
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
	n3wCloseLink(m, 1)
	res, err := MpcRunOtSender(m, 1, "lwe", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	mpcmWantAbort(t, err, "disconnect", 1)
}

func TestN3wOtLweSenderChecksThePadHash(t *testing.T) {
	for _, c := range []struct {
		name string
		hash string
		want bool
	}{
		{"right hash", mpcOtSha(n3wPads[0][0]), true},
		{"wrong hash", mpcOtSha(n3wPads[0][1]), false},
		{"not a hash", "", false},
	} {
		n3wInstall(t, n3wLwe{send: n3wOkSend})
		m := n3wMesh(0, 1)
		n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
		n3wFeed(m, 1, "ot-verify", map[string]any{"choices": []any{0.0}, "padHashes": []any{c.hash}})
		res, err := MpcRunOtSender(m, 1, "lwe", 1)
		if err != nil || res == nil || res.Matched != c.want || res.Role != "sender" || res.Kind != "lwe" || res.Count != 1 {
			t.Fatalf("%s: got %+v %v", c.name, res, err)
		}
		if res.PadDigest != mpcOtSha(n3wPads[0][0], n3wPads[0][1]) {
			t.Fatalf("%s: pad digest %s", c.name, res.PadDigest)
		}
	}
}

func TestN3wOtLweSenderReturnsTheDoneSendFailure(t *testing.T) {
	n3wInstall(t, n3wLwe{send: n3wOkSend})
	m := n3wMesh(0, 1)
	n3wFailOnSend(m, "ot-done")
	n3wFeed(m, 1, "ot-recv", n3wRecvMsg(n3wB64(32, 0)))
	n3wFeed(m, 1, "ot-verify", map[string]any{"choices": []any{0.0}, "padHashes": []any{mpcOtSha(n3wPads[0][0])}})
	res, err := MpcRunOtSender(m, 1, "lwe", 1)
	if res != nil || err == nil {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestN3wOtLweReceiverReturnsALibraryError(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: func([]int) ([]byte, [][2][]byte, [][]byte, any, error) {
		return nil, nil, nil, nil, errors.New("boom")
	}})
	res, err := MpcRunOtReceiver(n3wMesh(0, 1), 1, "lwe", 1)
	n3wWantErrContains(t, res, err, "boom")
}

func TestN3wOtLweReceiverReturnsASendFailure(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: n3wOkReceive})
	m := n3wMesh(0, 1)
	n3wFailOnSend(m, "ot-recv")
	res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
	if res != nil || err == nil {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestN3wOtLweReceiverReturnsTheDisconnectWhileAwaitingCiphertexts(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: n3wOkReceive})
	m := n3wMesh(0, 1)
	n3wCloseLink(m, 1)
	res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	mpcmWantAbort(t, err, "disconnect", 1)
}

func TestN3wOtLweReceiverRefusesBadRecovery(t *testing.T) {
	for _, c := range []struct {
		name string
		rec  func(any, [][2][]byte) ([][]byte, error)
		want string
	}{
		{"error", func(any, [][2][]byte) ([][]byte, error) { return [][]byte{{1}}, errors.New("boom") }, "round 'ot-ct': boom"},
		{"wrong count", func(any, [][2][]byte) ([][]byte, error) { return nil, nil }, "round 'ot-ct': bad recovered pads"},
	} {
		n3wInstall(t, n3wLwe{receive: n3wOkReceive, recover: c.rec})
		m := n3wMesh(0, 1)
		n3wFeed(m, 1, "ot-ct", []any{[]any{"AAAA", "AAAA"}})
		res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
		if res != nil {
			t.Fatalf("%s: got %+v", c.name, res)
		}
		a := mpcmWantAbort(t, err, "malformed", 1)
		if !strings.Contains(a.Error(), c.want) {
			t.Fatalf("%s: detail %s", c.name, a.Error())
		}
	}
}

func TestN3wOtLweReceiverReturnsTheDisconnectWhileAwaitingDone(t *testing.T) {
	n3wInstall(t, n3wLwe{receive: n3wOkReceive, recover: func(any, [][2][]byte) ([][]byte, error) { return [][]byte{{1}}, nil }})
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-ct", []any{[]any{"AAAA", "AAAA"}})
	n3wCloseLink(m, 1)
	res, err := MpcRunOtReceiver(m, 1, "lwe", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	mpcmWantAbort(t, err, "disconnect", 1)
}

func n3wSMessage(t *testing.T, binding MpcBaseOtBinding, bumpZ bool) map[string]any {
	t.Helper()
	setup, err := MpcMalBaseOtSenderSetup(MpcSecureOtRandom(), binding)
	if err != nil {
		t.Fatal(err)
	}
	z := setup.Proof.Z
	if bumpZ {
		z = new(big.Int).Add(z, big.NewInt(1))
	}
	return map[string]any{"S": MpcPtJ(setup.S), "U": MpcPtJ(setup.Proof.U), "z": MpcHx(z)}
}

func TestN3wOtReceiverAbortsMalformedOnAnInvalidBinding(t *testing.T) {
	m := n3wMesh(-1, 1)
	n3wFeed(m, 1, "ot-S", n3wSMessage(t, mpcOtBinding(n3wMesh(0, 1), 0, 1), false))
	res, err := MpcRunOtReceiver(m, 1, "ec", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	a := mpcmWantAbort(t, err, "malformed", 1)
	if f := m.Failed(); f != a {
		t.Fatalf("the mesh must be poisoned with the same abort: %v", f)
	}
}

func TestN3wOtReceiverAbortsOnABadProofAndPoisonsTheMesh(t *testing.T) {
	m := n3wMesh(0, 1)
	n3wFeed(m, 1, "ot-S", n3wSMessage(t, mpcOtBinding(m, 1, 0), true))
	res, err := MpcRunOtReceiver(m, 1, "ec", 1)
	if res != nil {
		t.Fatalf("got %+v", res)
	}
	a := mpcmWantAbort(t, err, "commitment", 1)
	if f := m.Failed(); f != a {
		t.Fatalf("the mesh must be poisoned with the same abort: %v", f)
	}
}

func TestN3wOtReceiverReturnsARSendFailure(t *testing.T) {
	m := n3wMesh(0, 1)
	n3wFailOnSend(m, "ot-R")
	n3wFeed(m, 1, "ot-S", n3wSMessage(t, mpcOtBinding(m, 1, 0), false))
	res, err := MpcRunOtReceiver(m, 1, "ec", 1)
	if res != nil || err == nil {
		t.Fatalf("got %+v %v", res, err)
	}
}
