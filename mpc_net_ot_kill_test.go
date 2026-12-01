package pca

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
)

func TestMpcUnb64Refusals(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		ln   int
		want string
	}{
		{"not a string", 7.0, -1, "bad base64"},
		{"not base64", "!!!!", -1, "bad base64"},
		{"non-canonical", "AB==", -1, "non-canonical base64"},
		{"wrong length", "AAAA", 4, "bad length"},
	} {
		b, err := mpcUnb64(c.v, c.ln)
		if b != nil || err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v %v", c.name, b, err)
		}
	}
	if b, err := mpcUnb64("AAAA", 3); err != nil || len(b) != 3 {
		t.Errorf("exact length: %v %v", b, err)
	}
}

func TestMpcUnb64PairsRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		want string
	}{
		{"not a list", "x", "bad ct array"},
		{"short list", []any{}, "bad ct array"},
		{"long list", []any{[]any{"AAAA", "AAAA"}, []any{"AAAA", "AAAA"}}, "bad ct array"},
		{"element not a list", []any{"x"}, "bad ct pair"},
		{"triple", []any{[]any{"AAAA", "AAAA", "AAAA"}}, "bad ct pair"},
		{"first bad", []any{[]any{"!!!!", "AAAA"}}, "bad base64"},
		{"second bad", []any{[]any{"AAAA", "!!!!"}}, "bad base64"},
	} {
		got, err := mpcUnb64Pairs(c.v, 1, "ct")
		if got != nil || err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v %v", c.name, got, err)
		}
	}
	if got, err := mpcUnb64Pairs([]any{[]any{"AAAA", "AAAA"}}, 1, "ct"); err != nil || len(got) != 1 || len(got[0][0]) != 3 {
		t.Errorf("valid: %v %v", got, err)
	}
}

func mpckPair(t *testing.T) []*MpcMesh {
	t.Helper()
	g := mpcmSetup(t, 2)
	ms := []*MpcMesh{g.mesh(t, 0, nil, nil), g.mesh(t, 1, nil, nil)}
	mpcmConnectAll(t, ms)
	return ms
}

type mpckSenderOut struct {
	res *MpcOtNetResult
	err error
}

// mpckDriveLweSender runs the lwe sender on node 1 against a hand-driven peer on node 0 that sends the given verify message.
func mpckDriveLweSender(t *testing.T, verify func(pad0 []byte) any) (mpckSenderOut, *MpcMesh) {
	t.Helper()
	MpcRegisterLweOt(fakeLwe{})
	t.Cleanup(func() { MpcRegisterLweOt(nil) })
	ms := mpckPair(t)
	done := make(chan mpckSenderOut, 1)
	go func() {
		r, err := MpcRunOtSender(ms[1], 0, "lwe", 1)
		done <- mpckSenderOut{r, err}
	}()
	b := func(n int, v byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{v}, n)) }
	msg := map[string]any{"rn": b(32, 0), "points": []any{[]any{b(1, 1), b(1, 2)}}, "rhos": []any{b(32, 0)}}
	if err := ms[0].Send(1, "ot-recv", msg); err != nil {
		t.Fatal(err)
	}
	ct, err := ms[0].Recv(1, "ot-ct", 0)
	if err != nil {
		t.Fatal(err)
	}
	pad0, err := base64.StdEncoding.DecodeString(ct.([]any)[0].([]any)[0].(string))
	if err != nil {
		t.Fatal(err)
	}
	if err := ms[0].Send(1, "ot-verify", verify(pad0)); err != nil {
		t.Fatal(err)
	}
	return <-done, ms[1]
}

func TestMpcNetOtSenderVerifyMessage(t *testing.T) {
	hash := func(p []byte) string { return mpcOtSha(p) }
	for _, c := range []struct {
		name    string
		msg     func(p []byte) any
		wantErr bool
		matched bool
	}{
		{"valid", func(p []byte) any { return map[string]any{"choices": []any{0.0}, "padHashes": []any{hash(p)}} }, false, true},
		{"no choices", func(p []byte) any { return map[string]any{"padHashes": []any{hash(p)}} }, true, false},
		{"no hashes", func(p []byte) any { return map[string]any{"choices": []any{0.0}} }, true, false},
		{"too many choices", func(p []byte) any {
			return map[string]any{"choices": []any{0.0, 0.0}, "padHashes": []any{hash(p)}}
		}, true, false},
		{"too many hashes", func(p []byte) any {
			return map[string]any{"choices": []any{0.0}, "padHashes": []any{hash(p), hash(p)}}
		}, true, false},
		{"choice not a number", func(p []byte) any { return map[string]any{"choices": []any{"0"}, "padHashes": []any{hash(p)}} }, false, false},
		{"choice out of range", func(p []byte) any { return map[string]any{"choices": []any{2.0}, "padHashes": []any{hash(p)}} }, false, false},
	} {
		out, mesh := mpckDriveLweSender(t, c.msg)
		if c.wantErr {
			if out.err == nil || out.res != nil {
				t.Errorf("%s: got %+v %v", c.name, out.res, out.err)
			}
			if f := mesh.Failed(); f == nil || f.Kind != "malformed" {
				t.Errorf("%s: mesh not failed as malformed: %v", c.name, f)
			}
			continue
		}
		if out.err != nil || out.res == nil || out.res.Matched != c.matched {
			t.Errorf("%s: got %+v %v", c.name, out.res, out.err)
		}
	}
}

func TestMpcNetOtSenderStopsWhenThePeerAborts(t *testing.T) {
	ms := mpckPair(t)
	done := make(chan mpckSenderOut, 1)
	go func() {
		r, err := MpcRunOtSender(ms[1], 0, "ec", 1)
		done <- mpckSenderOut{r, err}
	}()
	if _, err := ms[0].Recv(1, "ot-S", 0); err != nil {
		t.Fatal(err)
	}
	ms[0].Fail(mpcAbortF("commitment", nil, 0, "stop", ""))
	out := <-done
	if out.err == nil || out.res != nil {
		t.Fatalf("got %+v %v", out.res, out.err)
	}
}

func TestMpcNetOtReceiverReturnsTheMeshFailure(t *testing.T) {
	ms := mpckPair(t)
	f := mpcAbortF("commitment", nil, 1, "stop", "")
	ms[1].Fail(f)
	res, err := MpcRunOtReceiver(ms[1], 0, "ec", 1)
	if res != nil || err != error(f) {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestMpcNetOtReceiverRefusesABadProof(t *testing.T) {
	ms := mpckPair(t)
	done := make(chan mpckSenderOut, 1)
	go func() {
		r, err := MpcRunOtReceiver(ms[1], 0, "ec", 1)
		done <- mpckSenderOut{r, err}
	}()
	setup, err := MpcMalBaseOtSenderSetup(MpcSecureOtRandom(), mpcOtBinding(ms[0], 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	z := new(big.Int).Add(setup.Proof.Z, big.NewInt(1))
	if err := ms[0].Send(1, "ot-S", map[string]any{"S": MpcPtJ(setup.S), "U": MpcPtJ(setup.Proof.U), "z": MpcHx(z)}); err != nil {
		t.Fatal(err)
	}
	out := <-done
	var ab *MpcNetAbort
	if out.res != nil || !errors.As(out.err, &ab) || ab.Kind != "commitment" {
		t.Fatalf("got %+v %v", out.res, out.err)
	}
}

func TestMpcNetOtTimingIsInMilliseconds(t *testing.T) {
	s, r, es, er := mpcoRun(t, "ec")
	if es != nil || er != nil {
		t.Fatal(es, er)
	}
	for _, x := range []*MpcOtNetResult{s, r} {
		if x.Ms <= 0 || x.Ms >= 60000 {
			t.Errorf("%s took %v ms", x.Role, x.Ms)
		}
	}
}
