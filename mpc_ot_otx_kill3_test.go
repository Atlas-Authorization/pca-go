package pca

import (
	"bytes"
	"reflect"
	"testing"
)

func TestP6xOtxMaskTailBoundaries(t *testing.T) {
	ones := func(n int) []uint32 {
		c := make([]uint32, n)
		for i := range c {
			c[i] = 0xFFFFFFFF
		}
		return c
	}
	for name, c := range map[string]struct {
		col   []uint32
		nbits int
		want  []uint32
	}{
		"word boundary clears the next word": {ones(2), 32, []uint32{0xFFFFFFFF, 0}},
		"inside a word":                      {ones(2), 40, []uint32{0xFFFFFFFF, 0xFF}},
		"past the end of a column":           {ones(1), 40, []uint32{0xFFFFFFFF}},
		"zero bits":                          {ones(2), 0, []uint32{0, 0}},
	} {
		MpcOtxMaskTail(c.col, c.nbits)
		if !reflect.DeepEqual(c.col, c.want) {
			t.Errorf("%s: %x want %x", name, c.col, c.want)
		}
	}
}

func TestP6xOtxLeBytesIsFourBytesPerWord(t *testing.T) {
	got := mpcOtxLeBytes([]uint32{0x04030201, 0x08070605}, 2)
	if !bytes.Equal(got, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("%v", got)
	}
}

func TestP6xOtxKosCombineColumnsScaleWithWidth(t *testing.T) {
	_, err := MpcOtxKosCombine(make([]uint32, 2*MpcOtCols-1), 2, nil)
	if err == nil || err.Error() != "kosCombine: columns or challenges too short" {
		t.Fatalf("%v", err)
	}
	if _, err := MpcOtxKosCombine(make([]uint32, 2*MpcOtCols), 2, nil); err != nil {
		t.Fatal(err)
	}
}
