package pca

import (
	"bytes"
	"math/big"
	"reflect"
	"testing"
)

func l6Words(n int, salt uint32) []uint32 {
	out := make([]uint32, n)
	for i := range out {
		out[i] = (uint32(i)+1)*0x9E3779B1 ^ (uint32(i)+salt)<<7 ^ salt*0x85EBCA6B
	}
	return out
}

func TestL6OtxBigToBytesRefusals(t *testing.T) {
	const msg = "bigToBytes: a non-negative value and length are required"
	for name, f := range map[string]func() error{
		"nil":      func() error { _, err := MpcOtxBigToBytes(nil, 1); return err },
		"negative": func() error { _, err := MpcOtxBigToBytes(big.NewInt(-1), 1); return err },
		"length":   func() error { _, err := MpcOtxBigToBytes(big.NewInt(5), -1); return err },
	} {
		if err := f(); err == nil || err.Error() != msg {
			t.Fatalf("%s: %v", name, err)
		}
	}
	got, err := MpcOtxBigToBytes(big.NewInt(0x0102), 3)
	if err != nil || !bytes.Equal(got, []byte{2, 1, 0}) {
		t.Fatalf("got %v %v", got, err)
	}
	if got, err := MpcOtxBigToBytes(big.NewInt(0), 0); err != nil || len(got) != 0 {
		t.Fatalf("zero length: %v %v", got, err)
	}
}

func TestL6OtxTranspose32IsTheBitTranspose(t *testing.T) {
	for _, off := range []int{0, 3} {
		a := l6Words(off+32+2, 1)
		in := append([]uint32(nil), a...)
		MpcOtxTranspose32(a, off)
		for r := 0; r < 32; r++ {
			for c := 0; c < 32; c++ {
				if got, want := a[off+r]>>uint(c)&1, in[off+c]>>uint(r)&1; got != want {
					t.Fatalf("off %d: bit %d of row %d is %d, want %d", off, c, r, got, want)
				}
			}
		}
		for i := range a {
			if (i < off || i >= off+32) && a[i] != in[i] {
				t.Fatalf("off %d: word %d outside the block changed", off, i)
			}
		}
	}
}

func TestL6OtxTransposeColsBoundsAndContent(t *testing.T) {
	const W, rows = 2, 40
	cols := l6Words(MpcOtCols*W, 2)
	out, err := MpcOtxTransposeCols(cols, W, rows)
	if err != nil || len(out) != rows*4 {
		t.Fatalf("%v len %d", err, len(out))
	}
	for j := 0; j < rows; j++ {
		for c := 0; c < MpcOtCols; c++ {
			if got, want := out[j*4+c/32]>>uint(c%32)&1, cols[c*W+j/32]>>uint(j%32)&1; got != want {
				t.Fatalf("row %d column %d: got %d want %d", j, c, got, want)
			}
		}
	}
	if out, err := MpcOtxTransposeCols(nil, 0, 0); err != nil || len(out) != 0 {
		t.Fatalf("empty: %v %v", out, err)
	}
	const msg = "transposeCols: columns too short for the requested rows"
	for name, c := range map[string]struct{ cols, w, rows int }{
		"negative rows": {0, 0, -1}, "negative width": {0, -1, 0}, "short columns": {0, 1, 0},
		"rows beyond the width": {MpcOtCols, 1, 33}, "one short": {MpcOtCols - 1, 1, 1},
	} {
		if _, err := MpcOtxTransposeCols(make([]uint32, c.cols), c.w, c.rows); err == nil || err.Error() != msg {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestL6OtxKosCombine(t *testing.T) {
	zero := []uint32{0, 0, 0, 0}
	if got, err := MpcOtxKosCombine(nil, 0, nil); err != nil || !reflect.DeepEqual(got, zero) {
		t.Fatalf("empty: %v %v", got, err)
	}
	if _, err := MpcOtxKosCombine(make([]uint32, MpcOtCols-1), 1, nil); err == nil || err.Error() != "kosCombine: columns or challenges too short" {
		t.Fatalf("short columns: %v", err)
	}
	if _, err := MpcOtxKosCombine(nil, -1, nil); err == nil {
		t.Fatal("negative width")
	}
	// a set bit past the end of a short challenge list reads zeros, whatever the length of the list
	high := make([]uint32, MpcOtCols)
	high[0] = 1 << 31
	for _, n := range []int{0, 100} {
		if got, err := MpcOtxKosCombine(high, 1, make([]uint32, n)); err != nil || !reflect.DeepEqual(got, zero) {
			t.Fatalf("chi len %d: %v %v", n, got, err)
		}
	}
	// a challenge list longer than 4*32*W words is used as it is
	low := make([]uint32, MpcOtCols)
	low[0] = 1
	chi := append([]uint32{1, 2, 3, 4}, make([]uint32, 4*32)...)
	if got, err := MpcOtxKosCombine(low, 1, chi); err != nil || !reflect.DeepEqual(got, []uint32{1, 2, 3, 4}) {
		t.Fatalf("long chi: %v %v", got, err)
	}
	// Horner: column 1 is multiplied by x once
	x := make([]uint32, MpcOtCols)
	x[1] = 1
	if got, err := MpcOtxKosCombine(x, 1, []uint32{1, 0, 0, 0}); err != nil || !reflect.DeepEqual(got, []uint32{2, 0, 0, 0}) {
		t.Fatalf("horner: %v %v", got, err)
	}
}

func TestL6OtxTmmoCrhRowBounds(t *testing.T) {
	if out, err := MpcOtxTmmoCrh(nil, 0, nil); err != nil || len(out) != 0 {
		t.Fatalf("no rows: %v %v", out, err)
	}
	if out, err := MpcOtxTmmoCrh([]uint32{1, 2, 3, 4}, 1, nil); err != nil || len(out) != 2 {
		t.Fatalf("one row: %v %v", out, err)
	}
	for _, rows := range [][]uint32{{1, 2, 3}, nil} {
		if _, err := MpcOtxTmmoCrh(rows, 1, nil); err == nil || err.Error() != "tmmoCrh: rows too short" {
			t.Fatalf("rows %v: %v", rows, err)
		}
	}
	if _, err := MpcOtxTmmoCrh(make([]uint32, 16), 4, nil); err != nil {
		t.Fatalf("four rows: %v", err)
	}
	if _, err := MpcOtxTmmoCrh(make([]uint32, 15), 4, nil); err == nil || err.Error() != "tmmoCrh: rows too short" {
		t.Fatalf("four rows, one word short: %v", err)
	}
	if _, err := MpcOtxTmmoCrh(nil, -1, nil); err == nil {
		t.Fatal("negative n")
	}
}
