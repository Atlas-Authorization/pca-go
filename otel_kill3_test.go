package pca

import (
	"math"
	"strings"
	"testing"
)

type p6xSpan struct{ exceptions []string; ended int }

func (s *p6xSpan) SetAttribute(string, any)    {}
func (s *p6xSpan) SetStatus(int, *string)      {}
func (s *p6xSpan) RecordException(m string)    { s.exceptions = append(s.exceptions, m) }
func (s *p6xSpan) End()                        { s.ended++ }

type p6xTracer struct{ span *p6xSpan }

func (t p6xTracer) StartSpan(string) OtelSpan { return t.span }

// A panicking guard has its panic text recorded on the span, the span ended, and the panic re-raised.
func TestP6xInstrumentGuardRecordsAndRepanics(t *testing.T) {
	span := &p6xSpan{}
	g := OtelInstrumentGuard(func(any) (any, error) { panic("guard boom") }, OtelOptions{Tracer: p6xTracer{span}})
	func() {
		defer func() {
			if p := recover(); p != "guard boom" {
				t.Fatalf("panic = %v", p)
			}
		}()
		_, _ = g(nil)
	}()
	if len(span.exceptions) != 1 || span.exceptions[0] != "guard boom" || span.ended != 1 {
		t.Fatalf("%v ended %d", span.exceptions, span.ended)
	}
}

// Text of exactly 256 units is returned whole, 257 is cut with an ellipsis.
func TestP6xRedactTextLengthBoundary(t *testing.T) {
	exact := strings.Repeat("a ", 128)
	if got := OtelRedactSecrets(exact); got != exact {
		t.Fatalf("256 units changed: %d", len(got))
	}
	if got := OtelRedactSecrets(exact + "b"); got != exact+"..." {
		t.Fatalf("257 units: %q", got[len(got)-5:])
	}
}

// otelNum refuses both infinities and NaN.
func TestP6xOtelNumNonFinite(t *testing.T) {
	for _, v := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if _, ok := otelNum(v); ok {
			t.Errorf("%v accepted", v)
		}
	}
	if f, ok := otelNum(2.5); !ok || f != 2.5 {
		t.Error("finite refused")
	}
}
