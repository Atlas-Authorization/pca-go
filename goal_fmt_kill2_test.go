package pca

import (
	"strings"
	"testing"
)

func TestN2xGoalFmtMoneyEveryTwoDecimalCurrency(t *testing.T) {
	for _, c := range []string{"USD", "EUR", "GBP", "CAD", "AUD", "CHF"} {
		if got, want := goalFmtMoney(c, "12345"), c+" 123.45"; got != want {
			t.Errorf("%s: %q want %q", c, got, want)
		}
	}
	for _, c := range []string{"JPY", "KRW"} {
		if got, want := goalFmtMoney(c, "12345"), c+" 12345"; got != want {
			t.Errorf("%s: %q want %q", c, got, want)
		}
	}
}

func TestN2xGoalFmtMoneyNonStringCurrencyIsRawMinorUnits(t *testing.T) {
	if got := goalFmtMoney(float64(5), "100"); !strings.HasSuffix(got, "(minor units)") {
		t.Fatalf("%q", got)
	}
}
