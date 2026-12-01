package pcawasm

import (
	"bytes"
	"math"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

func l14cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func l14u(n int) []byte {
	var out []byte
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if n == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func l14s(n int) []byte {
	var out []byte
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if (n == 0 && b&0x40 == 0) || (n == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func l14name(s string) []byte { return l14cat(l14u(len(s)), []byte(s)) }

func l14sec(id byte, body []byte) []byte { return l14cat([]byte{id}, l14u(len(body)), body) }

func l14vec(items ...[]byte) []byte { return l14cat(l14u(len(items)), l14cat(items...)) }

func l14fn(body []byte) []byte {
	b := l14cat([]byte{0}, body, []byte{0x0B}) // no locals
	return l14cat(l14u(len(b)), b)
}

func l14i32(n int) []byte { return l14cat([]byte{0x41}, l14s(n)) }

// l14mod is a core module importing the named pca:act functions (each typed (i32,i32,i32)->i32), exporting memory (1 page, max 1) and
// `run: () -> result` with the given body. A non-nil start body adds a () -> () start function.
func l14mod(imports []string, result byte, body, start []byte) []byte {
	types := l14vec([]byte{0x60, 3, 0x7F, 0x7F, 0x7F, 1, 0x7F}, []byte{0x60, 0, 1, result}, []byte{0x60, 0, 0})
	var imps [][]byte
	for _, n := range imports {
		imps = append(imps, l14cat(l14name("pca:act"), l14name(n), []byte{0, 0}))
	}
	funcs := [][]byte{{1}}
	code := [][]byte{l14fn(body)}
	if start != nil {
		funcs = append(funcs, []byte{2})
		code = append(code, l14fn(start))
	}
	exports := l14vec(l14cat(l14name("memory"), []byte{2, 0}), l14cat(l14name("run"), []byte{0}, l14u(len(imports))))
	out := l14cat([]byte{0, 0x61, 0x73, 0x6D, 1, 0, 0, 0}, l14sec(1, types), l14sec(2, l14vec(imps...)), l14sec(3, l14vec(funcs...)),
		l14sec(5, l14vec([]byte{1, 1, 1})), l14sec(7, exports))
	if start != nil {
		out = l14cat(out, l14sec(8, l14u(len(imports)+1)))
	}
	return l14cat(out, l14sec(10, l14vec(code...)))
}

func l14verbCall(h, p, c int) []byte {
	return l14cat(l14i32(h), l14i32(p), l14i32(c), []byte{0x10, 0})
}

func l14spin() []byte { return []byte{0x03, 0x40, 0x0C, 0x00, 0x0B} }

func TestL14EmptyEntryDefaultsToRun(t *testing.T) {
	table, _ := newTable(t, fixed(42))
	want(t, RunCoreModule(table, tool(nil), "", CoreOptions{Fuel: fuel}), true, 42, "")
}

func TestL14DefaultModuleSizeCap(t *testing.T) {
	table, _ := newTable(t, nil)
	want(t, run(table, make([]byte, 1<<20), CoreOptions{}), false, 0, "malformed_module") // exactly the cap is allowed through
	want(t, run(table, make([]byte, 1<<20+1), CoreOptions{}), false, 0, "module_size")
	w := tool(nil)
	table2, _ := newTable(t, fixed(42))
	want(t, run(table2, w, CoreOptions{MaxModuleBytes: len(w)}), true, 42, "") // a module exactly at the cap runs
}

func TestL14MemoryPagesAtTheCapAreAccepted(t *testing.T) {
	for _, c := range []struct {
		pages int
		o     CoreOptions
	}{{256, CoreOptions{}}, {3, CoreOptions{MaxMemoryPages: 3}}} {
		table, _ := newTable(t, fixed(42))
		m := map[string]any{"min": c.pages, "max": c.pages}
		want(t, run(table, tool(map[string]any{"memory": m}), c.o), true, 42, "")
	}
}

func TestL14TwoMemoriesAreRefused(t *testing.T) {
	table, _ := newTable(t, fixed(42))
	b := bytes.Replace(tool(nil), []byte{5, 4, 1, 1, 1, 1}, []byte{5, 7, 2, 1, 1, 1, 1, 1, 1}, 1)
	want(t, run(table, b, CoreOptions{}), false, 0, "memory_limits")
}

func TestL14DefaultResultCap(t *testing.T) {
	mem := map[string]any{"min": 17, "max": 17}
	w := pca.BuildTool(map[string]any{"calls": []any{map[string]any{"handle": 1, "ptr": 0, "cap": 1<<20 + 1}}, "memory": mem})
	table, _ := newTable(t, fixed(make([]byte, 1<<20)...))
	want(t, run(table, w, CoreOptions{}), true, 1<<20, "")
	table2, _ := newTable(t, fixed(make([]byte, 1<<20+1)...))
	want(t, run(table2, w, CoreOptions{}), true, -3, "")
}

func TestL14ImportModuleMustBeTheHostModule(t *testing.T) {
	table, log := newTable(t, fixed(1))
	got := run(table, tool(map[string]any{"extraImports": []any{map[string]any{"module": "env", "name": "invoke"}}}), CoreOptions{})
	want(t, got, false, 0, "ambient_import:env.invoke")
	if len(log.Entries) != 0 {
		t.Fatal("a refused module must not touch the table")
	}
}

func TestL14AllowedImportWithWrongTypeIsALinkError(t *testing.T) {
	table, _ := newTable(t, fixed(1))
	got := run(table, tool(map[string]any{"extraImports": []any{map[string]any{"module": "pca:act", "name": "handle_count"}}}), CoreOptions{})
	want(t, got, false, 0, "trap:LinkError")
}

func TestL14MemoryExportMissingOrNotAMemoryIsBadMemory(t *testing.T) {
	for _, patch := range [][2][]byte{
		{[]byte("memory"), []byte("memorx")}, // no export called memory
		{append([]byte{6}, "memory\x02\x00"...), append([]byte{6}, "memory\x00\x00"...)}, // export memory is a function
	} {
		table, log := newTable(t, fixed(1, 2, 3, 4))
		b := bytes.Replace(call(1, 0, 8), patch[0], patch[1], 1)
		want(t, run(table, b, CoreOptions{}), true, -4, "")
		if len(log.Entries) != 0 {
			t.Fatal("a bad window must not spend a use")
		}
	}
}

func TestL14WindowEndingAtTheEndOfMemoryIsValid(t *testing.T) {
	table, _ := newTable(t, fixed('a', 'b', 'c', 'd'))
	want(t, run(table, call(1, 65528, 8), CoreOptions{}), true, 4, "")
}

func TestL14ResultExactlyFillingTheWindowAndTheCap(t *testing.T) {
	table, _ := newTable(t, fixed('a', 'b', 'c', 'd'))
	want(t, run(table, call(1, 0, 4), CoreOptions{}), true, 4, "")
	table2, _ := newTable(t, fixed('a', 'b', 'c', 'd'))
	want(t, run(table2, call(1, 0, 4), CoreOptions{MaxResultBytes: 4}), true, 4, "")
}

func TestL14OversizedCapIsValidatedAgainstTheCapNotThePointer(t *testing.T) {
	table, log := newTable(t, fixed('a', 'b', 'c', 'd'))
	want(t, run(table, call(1, 0, 100000), CoreOptions{}), true, -4, "")
	if len(log.Entries) != 0 {
		t.Fatal("a bad window must not spend a use")
	}
}

func TestL14HandleVerbCodes(t *testing.T) {
	for _, c := range []struct {
		h, p, cap int
		want      int64
	}{{9, 0, 16, -1}, {1, 65534, 16, -4}, {1, 0, 5, 5}, {1, 0, 4, -3}} {
		table, _ := newTable(t, nil)
		w := l14mod([]string{"handle_verb"}, 0x7F, l14verbCall(c.h, c.p, c.cap), nil)
		want(t, run(table, w, CoreOptions{}), true, c.want, "")
	}
}

func TestL14ReturnValueTypes(t *testing.T) {
	f32 := []byte{0x43, 0, 0, 0xB0, 0x40}                   // 5.5
	f64 := []byte{0x44, 0, 0, 0, 0, 0, 0, 0x16, 0x40}       // 5.5
	i64 := l14cat([]byte{0x42}, l14s(4294967301))           // does not fit an i32
	for _, c := range []struct {
		result byte
		body   []byte
		want   int64
	}{{0x7E, i64, 4294967301}, {0x7D, f32, 5}, {0x7C, f64, 5}} {
		table, _ := newTable(t, nil)
		want(t, run(table, l14mod(nil, c.result, c.body, nil), CoreOptions{}), true, c.want, "")
	}
}

func TestL14TrapsClassifyAsRuntimeError(t *testing.T) {
	table, _ := newTable(t, nil)
	oob := l14cat(l14i32(70000), []byte{0x28, 2, 0}) // i32.load past the one page
	want(t, run(table, l14mod(nil, 0x7F, oob, nil), CoreOptions{}), false, 0, "trap:RuntimeError")
	// a trap in the start function surfaces while instantiating
	want(t, run(table, l14mod(nil, 0x7F, l14i32(1), []byte{0x00}), CoreOptions{}), false, 0, "trap:RuntimeError")
}

func TestL14StartFunctionLoopIsStoppedByFuelAndDeadline(t *testing.T) {
	table, _ := newTable(t, nil)
	w := l14mod(nil, 0x7F, l14i32(1), l14spin())
	want(t, run(table, w, CoreOptions{Fuel: 50_000}), false, 0, "fuel_exhausted")
	want(t, run(table, w, CoreOptions{Fuel: 1 << 52, TimeoutMs: 200}), false, 0, "timeout")
}

func TestL14ReceiptLogFailureTrapsTheGuest(t *testing.T) {
	log := pca.NewSandboxReceiptLog(func() float64 { return math.NaN() }, nil)
	table := pca.NewHandleTable("wasi_no_ambient", log, fixed(1), func() float64 { return 0 })
	mintOp(t, table, "fetch", "https://example.com/a")
	want(t, run(table, call(1, 0, 8), CoreOptions{}), false, 0, "trap:RuntimeError")
}
