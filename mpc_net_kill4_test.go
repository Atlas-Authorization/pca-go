package pca

import (
	"math/big"
	"testing"
)

func TestM4xMpcStringifyDisclosureOrderNeedsExactlyFiveMembers(t *testing.T) {
	got, err := MpcStringify(map[string]any{"bits": 1, "y": 2, "z": 3, "recv": 4, "rho": 5, "extra": 6})
	if want := `{"bits":1,"extra":6,"recv":4,"rho":5,"y":2,"z":3}`; err != nil || got != want {
		t.Fatalf("six members are sorted, none dropped: %q %v", got, err)
	}
	got, err = MpcStringify(map[string]any{"bits": 1, "y": 2, "z": 3, "recv": 4, "rho": 5})
	if want := `{"bits":1,"y":2,"z":3,"recv":4,"rho":5}`; err != nil || got != want {
		t.Fatalf("the full disclosure shape takes the wire order: %q %v", got, err)
	}
}

func TestM4xMpcQuoteEscapesAnInvalidByte(t *testing.T) {
	got, err := MpcStringify("a\xffb")
	if want := `"a�b"`; err != nil || got != want {
		t.Fatalf("%q %v", got, err)
	}
}

func TestM4xMpcAwParseWithNoKeysStillParsesTheValue(t *testing.T) {
	if _, err := MpcAwParse([]*big.Int{}, 0, 0, 1, 0, false); err == nil || err.Error() != "paParse: short input" {
		t.Fatalf("a short input is refused even with no keys: %v", err)
	}
	aw, err := MpcAwParse([]*big.Int{big.NewInt(9)}, 0, 0, 1, 0, false)
	if err != nil || aw.V.X.Int64() != 9 || len(aw.M) != 0 {
		t.Fatalf("%+v %v", aw, err)
	}
}

func TestM4xMpcParseDisclosureRefusesEachBadBitsShape(t *testing.T) {
	for name, bits := range map[string]any{"wrong length": "0", "not binary": "0x", "not a string": 5} {
		_, err := MpcParseDisclosure([]any{map[string]any{"bits": bits}}, 1, 2, nil)
		if err == nil || err.Error() != "bad choice bits" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
