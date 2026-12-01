package pca

import (
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	ed "filippo.io/edwards25519"
)

func TestMpcOfflineKillExtensionMessageRoundTrip(t *testing.T) {
	u := make([]*big.Int, MpcOtKappa)
	for i := range u {
		u[i] = big.NewInt(int64(i + 1))
	}
	// 130 rows is not a multiple of 8, so each column needs 17 bytes
	raw := mpcEncodeU(&MpcExtRoundMsg{U: u, X: big.NewInt(5), TComb: big.NewInt(9)}, 130)
	got, err := mpcDecodeU(raw, 130)
	if err != nil {
		t.Fatal(err)
	}
	for i := range u {
		if got.U[i].Cmp(u[i]) != 0 {
			t.Fatalf("column %d: %v", i, got.U[i])
		}
	}
	if got.X.Int64() != 5 || got.TComb.Int64() != 9 {
		t.Fatalf("x/t: %v %v", got.X, got.TComb)
	}
	bad := raw.(map[string]any)
	bad["x"] = "zz"
	if _, err := mpcDecodeU(bad, 130); err == nil || err.Error() != "bad 128-bit value" {
		t.Fatalf("a malformed x must be refused: %v", err)
	}
}

func TestMpcOfflineKillCiphertextAndPairParsing(t *testing.T) {
	if _, err := mpcDecodeY("nope", 1); err == nil || err.Error() != "bad ciphertext message" {
		t.Fatalf("decodeY: %v", err)
	}
	if _, err := mpcParsePairs([]any{}, 2, 16); err == nil || err.Error() != "bad pair array" {
		t.Fatalf("a short pair array must be refused: %v", err)
	}
	good := MpcB64(make([]byte, 16))
	if _, err := mpcParsePairs([]any{[]any{"!!", good}}, 1, 16); err == nil || err.Error() != "bad base64" {
		t.Fatalf("a malformed first half must be refused: %v", err)
	}
	if ps, err := mpcParsePairs([]any{[]any{good, good}}, 1, 16); err != nil || len(ps) != 1 {
		t.Fatalf("a well formed pair: %v", err)
	}
}

// mpcKillFirstRound runs the offline phase of party 0 of 2 against a peer whose first (ob-S) message is raw.
func mpcKillFirstRound(t *testing.T, raw any) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	_, err = mpcRunOfflineNet(mpcOfflineArgs{
		mesh: &MpcMesh{}, id: 0, n: 2, C: 1, keys: 1, partners: 1, sessionID: "s",
		exchange: func(rd string, mine func(int) any, parse mpcParse, _ time.Duration) (map[int]any, error) {
			if rd != "ob-S" {
				return nil, errors.New("unexpected round " + rd)
			}
			v, err := parse(1, raw)
			if err != nil {
				return nil, err
			}
			return map[int]any{1: v}, nil
		},
		bad: func(p int, what string) error { return fmt.Errorf("bad %d %s", p, what) },
	})
	return err
}

func TestMpcOfflineKillBaseOtSetupMessage(t *testing.T) {
	if err := mpcKillFirstRound(t, "not an object"); err == nil || err.Error() != "bad 1 bad S message" {
		t.Fatalf("a non-object S message: %v", err)
	}
	g := MpcPtJ(ed.NewGeneratorPoint())
	raw := map[string]any{"U": g, "z": "1", "S": "zz"}
	if err := mpcKillFirstRound(t, raw); err == nil || err.Error() != "bad point" {
		t.Fatalf("an unparsable S point must be refused: %v", err)
	}
}
