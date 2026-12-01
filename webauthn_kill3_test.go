package pca

import "testing"

func TestM1xCoseReadValueAndMajorTypeErrorsReportOffsetZero(t *testing.T) {
	for _, in := range [][]byte{
		{0xa1, 0x01},       // a map whose value is missing
		{0xa1, 0x01, 0x60}, // a map whose value has an unsupported major type
		{0x60},             // an unsupported major type
	} {
		v, p, err := coseRead(in, 0)
		if err == nil || p != 0 || v != nil {
			t.Fatalf("% x: got %v offset %d err %v", in, v, p, err)
		}
	}
}
