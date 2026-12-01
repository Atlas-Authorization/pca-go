package pca

import (
	"strings"
	"testing"
)

func TestP6xRimXMLTooDeepUnterminatedConstructsEndTheScanAtOnce(t *testing.T) {
	open := func(n int) string { return strings.Repeat("<a>", n) }
	for name, xml := range map[string]string{
		"comment": "<!--" + open(66),
		"cdata":   "<![CDATA[" + open(66),
		"pi":      "<?" + open(66),
	} {
		if rimXMLTooDeep(xml) {
			t.Errorf("%s: an unterminated construct ends the scan", name)
		}
	}
}

func TestP6xRimXMLTooDeepDoctypeAndHiddenTags(t *testing.T) {
	open := func(n int) string { return strings.Repeat("<a>", n) }
	if !rimXMLTooDeep("<!>" + open(65)) {
		t.Error("an empty declaration ends at its own '>'")
	}
	if rimXMLTooDeep("<!--<x><y>-->" + open(64)) {
		t.Error("tags inside a comment are not elements")
	}
	if rimXMLTooDeep("<![CDATA[<x><y>]]>" + open(64)) {
		t.Error("tags inside CDATA are not elements")
	}
}

func TestP6xChainRevocationFloatIndexIsRequired(t *testing.T) {
	r := r11NewRig(t, true, true)
	crls := [][]byte{r.crl(t, r.root, r.rootK)}
	got := checkNvidiaChainRevocation(r.chain, crls, g12Now, nil, []float64{0})
	if !strings.HasPrefix(got, "no verified CRL from the issuer of chain certificate '") {
		t.Fatalf("a listed index without a CRL from its issuer is refused: %q", got)
	}
}
