package pca

import (
	"reflect"
	"testing"
)

func TestN3yOtxTransposeColsLengthScalesWithWidth(t *testing.T) {
	// W=2 needs 256 words: 255 is one short even though it exceeds 128/2
	if _, err := MpcOtxTransposeCols(make([]uint32, 2*MpcOtCols-1), 2, 1); err == nil ||
		err.Error() != "transposeCols: columns too short for the requested rows" {
		t.Fatalf("got %v", err)
	}
	if _, err := MpcOtxTransposeCols(make([]uint32, 2*MpcOtCols), 2, 1); err != nil {
		t.Fatal(err)
	}
}

func TestN3yOtxKosCombineZeroPadsShortChallengesAtWidthTwo(t *testing.T) {
	const W = 2
	cols := make([]uint32, MpcOtCols*W)
	for i := range cols {
		cols[i] = 0xFFFFFFFF
	}
	short := []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	full := make([]uint32, 4*32*W)
	copy(full, short)
	want, err := MpcOtxKosCombine(cols, W, full)
	if err != nil {
		t.Fatal(err)
	}
	got, err := MpcOtxKosCombine(cols, W, short)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v want %v", got, err, want)
	}
	got, err = MpcOtxKosCombine(cols, W, nil)
	if err != nil || !reflect.DeepEqual(got, []uint32{0, 0, 0, 0}) {
		t.Fatalf("no challenges: %v %v", got, err)
	}
}

func TestN3yOtxTmmoCrhNilTweakIsTheZeroTweak(t *testing.T) {
	rows := []uint32{1, 2, 3, 4, 5, 6, 7, 8}
	a, err := MpcOtxTmmoCrh(rows, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MpcOtxTmmoCrh(rows, 2, &MpcOtTweak{Offset: 0, Domain: []uint32{0, 0}})
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("%v %v %v", a, b, err)
	}
	c, err := MpcOtxTmmoCrh(rows, 2, &MpcOtTweak{Offset: 1, Domain: []uint32{0, 0}})
	if err != nil || reflect.DeepEqual(a, c) {
		t.Fatalf("the offset is part of the hash: %v %v", c, err)
	}
	d, err := MpcOtxTmmoCrh(rows, 2, &MpcOtTweak{Offset: 0, Domain: []uint32{1, 0}})
	if err != nil || reflect.DeepEqual(a, d) {
		t.Fatalf("the domain is part of the hash: %v %v", d, err)
	}
}

func TestN3yOtxTmmoCrhOffsetBounds(t *testing.T) {
	rows := []uint32{1, 2, 3, 4}
	if _, err := MpcOtxTmmoCrh(rows, 1, &MpcOtTweak{Offset: 1<<53 - 1, Domain: []uint32{0, 0}}); err != nil {
		t.Fatalf("the largest safe offset: %v", err)
	}
	for _, off := range []int64{1 << 53, -1} {
		_, err := MpcOtxTmmoCrh(rows, 1, &MpcOtTweak{Offset: off, Domain: []uint32{0, 0}})
		if err == nil || err.Error() != "tmmoCrh: tweak offset must be a non-negative safe integer" {
			t.Fatalf("offset %d: %v", off, err)
		}
	}
}
