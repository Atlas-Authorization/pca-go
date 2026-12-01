package pca

import "testing"

func n3xReceiptSkeleton(v, kind any) map[string]any {
	return map[string]any{"v": v, "kind": kind, "detector": nil, "version": nil, "input_digest": nil, "verdict": nil, "categories": nil, "iat": nil, "sig": nil}
}

func TestN3xDetectorReceiptVersionAndKindEachChecked(t *testing.T) {
	want := "not a pca-detector-receipt v1"
	if got := DetectorReceiptShapeError(n3xReceiptSkeleton(jsNumber(1), "other")); got != want {
		t.Fatalf("wrong kind: %q", got)
	}
	if got := DetectorReceiptShapeError(n3xReceiptSkeleton(jsNumber(2), "pca-detector-receipt")); got != want {
		t.Fatalf("wrong version: %q", got)
	}
	if got := DetectorReceiptShapeError(n3xReceiptSkeleton("x", "pca-detector-receipt")); got != want {
		t.Fatalf("non-numeric version: %q", got)
	}
}

func TestN3xDetectorReceiptBadCategoryIdMessage(t *testing.T) {
	r := n3xReceiptSkeleton(jsNumber(1), "pca-detector-receipt")
	r["detector"] = "gw"
	r["version"] = "1"
	r["input_digest"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	r["verdict"] = "suspicious"
	r["categories"] = []any{"Bad Name!"}
	if got := DetectorReceiptShapeError(r); got != "categories must be 0..8 ids" {
		t.Fatalf("bad category id: %q", got)
	}
}
