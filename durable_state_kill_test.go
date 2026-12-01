//go:build unix

package pca

// Behaviour tests for the helpers and the operator-recovery path of the durable state store.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestDsKillIsHex64(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 4)
	if !dsIsHex64(good) {
		t.Fatal("valid hex rejected")
	}
	for _, bad := range []string{
		"", good[:63], good + "0",
		strings.Repeat("0", 63) + "g",
		strings.Repeat("0", 63) + "A",
		strings.Repeat("0", 63) + "/",
		strings.Repeat("0", 63) + ":",
		strings.Repeat("0", 63) + "`",
	} {
		if dsIsHex64(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	if !dsIsHex64(strings.Repeat("9", 64)) || !dsIsHex64(strings.Repeat("f", 64)) || !dsIsHex64(strings.Repeat("a", 64)) {
		t.Fatal("range ends rejected")
	}
}

func TestDsKillCmp16(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"a", "b", -1}, {"b", "a", 1}, {"a", "a", 0}, {"a", "ab", -1}, {"abc", "a", 2},
		{"ab", "ac", -1}, {"ac", "ab", 1},
		// code-unit order: U+1F600 is a surrogate pair (0xD83D...) and sorts before U+FFFF
		{"\U0001F600", "￿", -1}, {"￿", "\U0001F600", 1},
	}
	for _, c := range cases {
		if got := dsCmp16(c.a, c.b); got != c.want {
			t.Fatalf("dsCmp16(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestDsKillParse(t *testing.T) {
	for _, bad := range []string{"", "   ", "{", "1 2", "{} x", "[1,"} {
		if _, ok := dsParse(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	v, ok := dsParse(` {"a": 12345678901234567890} `)
	if !ok {
		t.Fatal("rejected valid")
	}
	if n := v.(map[string]any)["a"]; n != json.Number("12345678901234567890") {
		t.Fatalf("number not preserved: %v", n)
	}
}

func TestDsKillSafeInt(t *testing.T) {
	type r struct {
		n  int64
		nz bool
		ok bool
	}
	cases := map[string]r{
		"5":                 {5, false, true},
		"-5":                {-5, false, true},
		"0":                 {0, false, true},
		"-0":                {0, true, true},
		"9007199254740991":  {9007199254740991, false, true},
		"-9007199254740991": {-9007199254740991, false, true},
		"9007199254740992":  {},
		"-9007199254740992": {},
		"1.5":               {},
		"1e400":             {},
		"-1e400":            {},
		"abc":               {},
		"NaN":               {},
		"Inf":               {},
		"-Inf":              {},
		"1e3":               {1000, false, true},
	}
	for in, want := range cases {
		n, nz, ok := dsSafeInt(json.Number(in))
		if (r{n, nz, ok}) != want {
			t.Fatalf("dsSafeInt(%s)=(%d,%v,%v) want %+v", in, n, nz, ok, want)
		}
	}
	if _, _, ok := dsSafeInt("5"); ok {
		t.Fatal("a string is not a number")
	}
	if dsIsGen(json.Number("0")) || !dsIsGen(json.Number("1")) || dsIsGen(json.Number("-1")) || dsIsGen(json.Number("1.5")) {
		t.Fatal("dsIsGen")
	}
}

func TestDsKillJsNum(t *testing.T) {
	cases := map[float64]string{5: "5", 1.5: "1.5", 1e20: "100000000000000000000", 1e21: "1e+21", 1e-7: "1e-07", -3: "-3", 0.5: "0.5"}
	for f, want := range cases {
		if got := dsJsNum(f); got != want {
			t.Fatalf("dsJsNum(%v)=%q want %q", f, got, want)
		}
	}
	nan := 0.0
	nan /= nan
	if dsJsNum(nan) != "NaN" {
		t.Fatal("NaN")
	}
}

func TestDsKillRandHexAndBootID(t *testing.T) {
	if len(dsBootID) != 24 {
		t.Fatalf("boot id is %d hex chars", len(dsBootID))
	}
	if len(dsRandHex(5)) != 10 {
		t.Fatal("dsRandHex length")
	}
	// The no-entropy fallback derives byte 8 from the same word as byte 0 (b[8]^b[0] is always 0xF8): real entropy never keeps that up.
	for i := 0; i < 4; i++ {
		b, err := hex.DecodeString(dsRandHex(16))
		if err != nil {
			t.Fatal(err)
		}
		if b[0]^b[8] != 0xF8 {
			return
		}
	}
	t.Fatal("dsRandHex used the deterministic fallback")
}

func TestDsKillProcStart(t *testing.T) {
	if dsProcStart(999999999) != "" {
		t.Fatal("a missing pid has no start time")
	}
	if runtime.GOOS != "linux" {
		return
	}
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Skip("no /proc")
	}
	st := string(b)
	f := strings.Fields(st[strings.LastIndex(st, ")")+1:])
	// after the comm field the first token is field 3, so field 22 is index 19
	if want := f[19]; dsProcStart(float64(os.Getpid())) != want {
		t.Fatalf("start %q want %q", dsProcStart(float64(os.Getpid())), want)
	}
}

func TestDsKillAllDigitsAndNames(t *testing.T) {
	if dsAllDigits("") || dsAllDigits("a") || dsAllDigits("a1") || dsAllDigits("1a") || dsAllDigits("1/") || dsAllDigits("1:") || !dsAllDigits("0123456789") {
		t.Fatal("dsAllDigits")
	}
	if g, ok := dsLockNameGen("state.lock.12"); !ok || g != 12 {
		t.Fatal("gen 12")
	}
	if g, ok := dsLockNameGen("state.lock.99999999999999999999999"); !ok || g != ^uint64(0) {
		t.Fatalf("overflow gen %d %v", g, ok)
	}
	for _, n := range []string{"state.lock.", "state.lock.1x", "state.lock", "xstate.lock.1", "state.lock.tmp-1"} {
		if _, ok := dsLockNameGen(n); ok {
			t.Fatalf("accepted %q", n)
		}
	}
	if f, ok := dsFenceEntry("state.fence.12-ab09"); !ok || f != 12 {
		t.Fatal("fence 12")
	}
	for _, n := range []string{"state.fence", "state.fence.12", "state.fence.12-", "state.fence.-ab", "state.fence.x-ab", "state.fence.1-AB", "state.fence.1-g", "state.fence.1-a/", "x.fence.1-ab"} {
		if _, ok := dsFenceEntry(n); ok {
			t.Fatalf("accepted %q", n)
		}
	}
	if _, ok := dsFenceEntry("state.fence.1-09af"); !ok {
		t.Fatal("hex tag range")
	}
}

func TestDsKillSlice16(t *testing.T) {
	cases := []struct {
		s    string
		n    int
		want string
	}{
		{"abc", 2, "ab"}, {"abc", 3, "abc"}, {"abc", 0, ""}, {"a\U0001F600b", 3, "a\U0001F600"}, {"a\U0001F600b", 2, "a"},
		{"￿x", 1, "￿"}, {"\U00010000a", 2, "\U00010000"}, {"\U00010000a", 1, ""},
	}
	for _, c := range cases {
		if got := dsSlice16(c.s, c.n); got != c.want {
			t.Fatalf("dsSlice16(%q,%d)=%q want %q", c.s, c.n, got, c.want)
		}
	}
}

func TestDsKillWriteExclDoesNotLeakDescriptors(t *testing.T) {
	d := t.TempDir()
	count := func() int {
		es, err := os.ReadDir("/dev/fd")
		if err != nil {
			return -1
		}
		return len(es)
	}
	before := count()
	for i := 0; i < 40; i++ {
		if err := dsWriteExcl(filepath.Join(d, fmt.Sprint("f", i)), "data"); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(d, "f3")); err != nil || string(b) != "data" {
		t.Fatalf("content %q %v", b, err)
	}
	if before >= 0 && count() > before+5 {
		t.Fatalf("descriptors leaked: %d -> %d", before, count())
	}
	if err := dsWriteExcl(filepath.Join(d, "f3"), "x"); err == nil {
		t.Fatal("must not overwrite")
	}
}

func dsKillFence(gen int, seq int, h string) string {
	return fmt.Sprintf(`{"v":1,"fence":{"gen":%d,"seq":%d,"h":%q}}`, gen, seq, h)
}

func TestDsKillReadFencesOrderAndErrors(t *testing.T) {
	h := strings.Repeat("a", 64)
	d := t.TempDir()
	for name, body := range map[string]string{
		"state.fence.10-bb": dsKillFence(10, 7, h),
		"state.fence.2-ab":  dsKillFence(2, 5, h),
		"state.fence.2-aa":  dsKillFence(2, 4, h),
	} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := ReadDurableFences(d)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(fs[0].Seq, fs[1].Seq, fs[2].Seq, len(fs))
	if got != "4 5 7 3" {
		t.Fatalf("order %s", got)
	}
	// the list file comes first
	if err := os.WriteFile(filepath.Join(d, "state.fence"), []byte(`{"v":1,"fences":[{"gen":1,"seq":0,"h":"`+h+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if fs, err = ReadDurableFences(d); err != nil || len(fs) != 4 || fs[0].Gen != 1 || fs[1].Seq != 4 {
		t.Fatalf("list first: %v %v", fs, err)
	}
	bad := func(listBody string, wantCode DurableStateErrorCode) {
		t.Helper()
		dd := t.TempDir()
		if err := os.WriteFile(filepath.Join(dd, "state.fence"), []byte(listBody), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadDurableFences(dd)
		de, ok := err.(*DurableStateError)
		if !ok || de.Code != wantCode {
			t.Fatalf("%q: %v", listBody, err)
		}
	}
	bad(`[1]`, DurableCorrupt)
	bad(`{"v":1,"fences":[5]}`, DurableCorrupt)
	bad(`{"v":2,"fences":[]}`, DurableCorrupt)
	bad(`{"v":1}`, DurableCorrupt)
	bad(`{"v":"1","fences":[]}`, DurableCorrupt)
	bad(`{"v":1,"fences":[{"gen":0,"seq":0,"h":"`+h+`"}]}`, DurableCorrupt)
	bad(`{"v":1,"fences":[{"gen":1,"seq":-1,"h":"`+h+`"}]}`, DurableCorrupt)
	bad(`{"v":1,"fences":[{"gen":1,"seq":-0,"h":"`+h+`"}]}`, DurableCorrupt)
	bad(`{"v":1,"fences":[{"gen":1,"seq":0,"h":"zz"}]}`, DurableCorrupt)
	bad(`{"v":1,"fences":[{"gen":1,"seq":0}]}`, DurableCorrupt)
	if fs, err := ReadDurableFences(t.TempDir()); err != nil || len(fs) != 0 {
		t.Fatalf("empty dir: %v %v", fs, err)
	}
	// seq 0 is a valid cut
	dd := t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.fence"), []byte(`{"v":1,"fences":[{"gen":1,"seq":0,"h":"`+h+`"}]}`), 0o600)
	if fs, err := ReadDurableFences(dd); err != nil || len(fs) != 1 {
		t.Fatalf("seq 0: %v %v", fs, err)
	}
	// an unreadable fence list is an I/O error, not a corrupt one
	dd = t.TempDir()
	_ = os.Mkdir(filepath.Join(dd, "state.fence"), 0o700)
	if _, err := ReadDurableFences(dd); err == nil || err.(*DurableStateError).Code != DurableIO {
		t.Fatalf("directory as fence list: %v", err)
	}
	// a per-entry file naming another generation than it holds
	dd = t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.fence.3-ab"), []byte(dsKillFence(4, 0, h)), 0o600)
	if _, err := ReadDurableFences(dd); err == nil || !strings.Contains(err.Error(), "names generation 3 but holds 4") {
		t.Fatalf("generation mismatch: %v", err)
	}
	dd = t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.fence.3-ab"), []byte(`{"v":1}`), 0o600)
	if _, err := ReadDurableFences(dd); err == nil {
		t.Fatal("entry without a fence")
	}
	dd = t.TempDir()
	_ = os.Mkdir(filepath.Join(dd, "state.fence.3-ab"), 0o700)
	if _, err := ReadDurableFences(dd); err == nil || err.(*DurableStateError).Code != DurableIO {
		t.Fatalf("directory as fence entry: %v", err)
	}
}

func TestDsKillJournalTail(t *testing.T) {
	h := strings.Repeat("b", 64)
	tail := func(content string) (int64, string) {
		d := t.TempDir()
		if content != "<none>" {
			_ = os.WriteFile(filepath.Join(d, "state.journal"), []byte(content), 0o600)
		}
		return dsJournalTail(d)
	}
	if s, hh := tail(`{"seq":1,"h":"` + strings.Repeat("c", 64) + "\"}\n" + `{"seq":2,"h":"` + h + "\"}\n\n"); s != 2 || hh != h {
		t.Fatalf("last record: %d %s", s, hh)
	}
	for _, c := range []string{"<none>", "", "not json\n", "[1]\n", `{"seq":0,"h":"` + h + "\"}\n", `{"seq":1,"h":"zz"}` + "\n", `{"seq":1}` + "\n", `{"seq":"1","h":"` + h + "\"}\n"} {
		if s, hh := tail(c); s != 0 || hh != dsGenesis {
			t.Fatalf("%q: %d %s", c, s, hh)
		}
	}
	if s, hh := tail(`{"seq":1,"h":"` + h + "\"}\n"); s != 1 || hh != h {
		t.Fatal("seq 1")
	}
}

func TestDsKillBodyHolderAndClassify(t *testing.T) {
	if b := dsBodyOfMap(map[string]any{"pid": json.Number("zz")}); b.hasPid {
		t.Fatal("an unparsable pid is not a pid")
	}
	b := dsBodyOfMap(map[string]any{"st": "held", "pid": json.Number("7"), "host": "h", "nonce": "n", "start": "s", "ns": "x", "recovering": json.Number("3")})
	if !b.held || b.pid != 7 || !b.hasPid || b.host != "h" || !b.hasHost || b.nonce != "n" || !b.hasNonce || b.start != "s" || b.ns != "x" || !b.hasNs || b.recovering != 3 || !b.hasRecov {
		t.Fatalf("%+v", b)
	}
	if dsBodyOfMap(map[string]any{"st": "free"}).held {
		t.Fatal("free is not held")
	}
	if dsViewOf([]any{}).held || dsViewOf(nil).held {
		t.Fatal("a non-object view is empty")
	}
	if !dsViewOf(map[string]any{}).held {
		t.Fatal("an object without st is held")
	}

	d := t.TempDir()
	kind := func(content string) dsClass {
		p := filepath.Join(d, "lock")
		_ = os.WriteFile(p, []byte(content), 0o600)
		return dsClassify(p).kind
	}
	cases := []struct {
		c    string
		want dsClass
	}{
		{`{"st":"held","pid":1,"host":"h","nonce":"n"}`, dsComplete},
		{`{"pid":1,"host":"h","nonce":"n"}`, dsComplete},
		{`{"st":"free"}`, dsFree},
		{`{"pid":1,"host":"h"}`, dsIncomplete},
		{`{"pid":1,"nonce":"n"}`, dsIncomplete},
		{`{"host":"h","nonce":"n"}`, dsIncomplete},
		{`{"pid":"1","host":"h","nonce":"n"}`, dsIncomplete},
		{`{"pid":1,"host":5,"nonce":"n"}`, dsIncomplete},
		{`{}`, dsIncomplete},
		{`[]`, dsIncomplete},
		{`"x"`, dsUnreadable},
		{`{`, dsUnreadable},
		{``, dsUnreadable},
	}
	for _, c := range cases {
		if got := kind(c.c); got != c.want {
			t.Fatalf("%s: kind %d want %d", c.c, got, c.want)
		}
	}
	if dsClassify(filepath.Join(d, "missing")).kind != dsUnreadable {
		t.Fatal("missing file")
	}
	if dsReadBody(filepath.Join(d, "missing")) != nil {
		t.Fatal("missing body")
	}
	_ = os.WriteFile(filepath.Join(d, "arr"), []byte(`[1]`), 0o600)
	if rb := dsReadBody(filepath.Join(d, "arr")); rb == nil || !rb.held {
		t.Fatal("array body is held")
	}
	_ = os.WriteFile(filepath.Join(d, "str"), []byte(`"x"`), 0o600)
	if dsReadBody(filepath.Join(d, "str")) != nil {
		t.Fatal("string body")
	}
}

func TestDsKillHolderAliveHere(t *testing.T) {
	me, host := float64(os.Getpid()), dsHostname()
	if dsHolderAliveHere(&dsLockBody{hasHost: true, host: host}) {
		t.Fatal("no pid recorded")
	}
	if !dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasHost: true, host: host}) {
		t.Fatal("live holder on this host")
	}
	if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasHost: true, host: host + "-other"}) {
		t.Fatal("another host cannot be judged")
	}
	if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, host: host}) {
		t.Fatal("a host that is not recorded cannot be judged")
	}
	if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: 999999999, hasHost: true, host: host}) {
		t.Fatal("dead pid")
	}
	if ns := dsMyNs(); ns != "" {
		if !dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasNs: true, ns: ns}) {
			t.Fatal("same namespace")
		}
		if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasNs: true, ns: ns + "x", hasHost: true, host: host}) {
			t.Fatal("another namespace")
		}
	}
	if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasNs: true, ns: ""}) {
		t.Fatal("an empty namespace is never judgeable")
	}
	if runtime.GOOS == "linux" {
		cur := dsProcStart(me)
		if cur == "" {
			t.Skip("no /proc")
		}
		if !dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasHost: true, host: host, start: cur}) {
			t.Fatal("matching start time")
		}
		if dsHolderAliveHere(&dsLockBody{hasPid: true, pid: me, hasHost: true, host: host, start: cur + "0"}) {
			t.Fatal("pid reused by another process")
		}
	}
}

func TestDsKillKillSelfIfIsGatedOnBothEnvVars(t *testing.T) {
	t.Setenv("PCA_DURABLE_TEST", "")
	t.Setenv(DurableRecoverCrashEnv, "p")
	dsKillSelfIf("p") // test switch off: must return
	t.Setenv("PCA_DURABLE_TEST", "1")
	dsKillSelfIf("other") // another point: must return
}

// ---- operator recovery ----

func dsKillLockDir(t *testing.T, body string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "state.lock.1"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

func dsKillDead(nonce string) string {
	return fmt.Sprintf(`{"st":"held","pid":999999999,"host":"gone","nonce":%q,"t":1}`, nonce)
}

func dsKillCode(err error) DurableStateErrorCode {
	if de, ok := err.(*DurableStateError); ok {
		return de.Code
	}
	return ""
}

func TestDsKillRecoverReleasesADeadHolder(t *testing.T) {
	d := dsKillLockDir(t, dsKillDead("n1"))
	res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Released || res.Reason != "released" || res.LockFile != filepath.Join(d, "state.lock.1") {
		t.Fatalf("%+v", res)
	}
	read := func(name string) map[string]any {
		b, err := os.ReadFile(filepath.Join(d, name))
		if err != nil {
			t.Fatal(err)
		}
		v, ok := dsParse(string(b))
		if !ok {
			t.Fatalf("%s: %s", name, b)
		}
		return v.(map[string]any)
	}
	l2 := read("state.lock.2")
	if l2["st"] != "held" || l2["pid"] != json.Number(fmt.Sprint(os.Getpid())) || l2["host"] != dsHostname() || l2["boot"] != dsBootID || l2["recovering"] != json.Number("1") {
		t.Fatalf("lock 2: %v", l2)
	}
	if n, _ := l2["nonce"].(string); len(n) != 24 {
		t.Fatalf("nonce %q", n)
	}
	if ns, has := l2["ns"]; has != (dsMyNs() != "") || (has && ns != dsMyNs()) {
		t.Fatalf("ns %v", l2)
	}
	if st, has := l2["start"]; has != (dsProcStart(float64(os.Getpid())) != "") || (has && st != dsProcStart(float64(os.Getpid()))) {
		t.Fatalf("start %v", l2)
	}
	if _, ok := l2["t"].(json.Number); !ok {
		t.Fatalf("t %v", l2)
	}
	l3 := read("state.lock.3")
	if l3["st"] != "free" || l3["recoveredFrom"] != json.Number("1") {
		t.Fatalf("lock 3: %v", l3)
	}
	fs, err := ReadDurableFences(d)
	if err != nil || len(fs) != 1 || fs[0].Gen != 2 || fs[0].Seq != 0 || fs[0].H != dsGenesis {
		t.Fatalf("fences %v %v", fs, err)
	}
	// the generation after the release is free: nothing left to recover
	res, err = RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}})
	if err != nil || res.Released || res.Reason != "not-held" || res.LockFile != filepath.Join(d, "state.lock.3") {
		t.Fatalf("again: %+v %v", res, err)
	}
	// no lock files at all
	res, err = RecoverDurableState(RecoverDurableStateOptions{Dir: t.TempDir(), Force: true, ExpectedUnreadable: true})
	if err != nil || res.Released || res.Reason != "not-held" || res.LockFile != "" {
		t.Fatalf("empty: %+v %v", res, err)
	}
}

func TestDsKillRecoverRefusals(t *testing.T) {
	holder := &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: t.TempDir(), ExpectedHolder: holder}); dsKillCode(err) != DurableInvalid || !strings.Contains(err.Error(), "requires force") {
		t.Fatalf("force: %v", err)
	}
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: t.TempDir(), Force: true}); dsKillCode(err) != DurableInvalid || !strings.Contains(err.Error(), "expectedHolder must be") {
		t.Fatalf("no holder: %v", err)
	}
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: t.TempDir(), Force: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 1}}); dsKillCode(err) != DurableInvalid {
		t.Fatalf("empty nonce: %v", err)
	}
	cases := []struct {
		name string
		body string
		opts RecoverDurableStateOptions
		want string
	}{
		{"wrong nonce", dsKillDead("n1"), RecoverDurableStateOptions{ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "zz"}}, "does not match the holder"},
		{"wrong host", dsKillDead("n1"), RecoverDurableStateOptions{ExpectedHolder: &DurableLockHolder{Host: "x", Pid: 999999999, Nonce: "n1"}}, "does not match the holder"},
		{"wrong pid", dsKillDead("n1"), RecoverDurableStateOptions{ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 5, Nonce: "n1"}}, "does not match the holder"},
		{"readable but unreadable asserted", dsKillDead("n1"), RecoverDurableStateOptions{ExpectedUnreadable: true}, "is readable"},
		{"readable and holder both given", dsKillDead("n1"), RecoverDurableStateOptions{ExpectedUnreadable: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}}, "is readable"},
		{"unreadable without assertion", "{", RecoverDurableStateOptions{ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 1, Nonce: "n"}}, "is unreadable"},
		{"incomplete without assertion", `{"st":"held","pid":1}`, RecoverDurableStateOptions{ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 1, Nonce: "n"}}, "incomplete holder record"},
		{"live holder", fmt.Sprintf(`{"st":"held","pid":%d,"host":%q,"nonce":"n1"}`, os.Getpid(), dsHostname()), RecoverDurableStateOptions{ExpectedHolder: &DurableLockHolder{Host: dsHostname(), Pid: float64(os.Getpid()), Nonce: "n1"}}, "alive in this PID namespace"},
		{"live incomplete holder", fmt.Sprintf(`{"st":"held","pid":%d,"host":%q}`, os.Getpid(), dsHostname()), RecoverDurableStateOptions{ExpectedUnreadable: true}, "alive in this PID namespace"},
		{"live incomplete holder numeric pid", fmt.Sprintf(`{"st":"held","pid":%d,"host":%q,"nonce":""}`, os.Getpid(), dsHostname()), RecoverDurableStateOptions{ExpectedUnreadable: true}, "(pid " + fmt.Sprint(os.Getpid()) + ")"},
		{"live incomplete holder string pid", fmt.Sprintf(`{"st":"held","pid":"abc","host":%q}`, dsHostname()), RecoverDurableStateOptions{ExpectedUnreadable: true}, ""},
	}
	for _, c := range cases {
		d := dsKillLockDir(t, c.body)
		c.opts.Dir, c.opts.Force = d, true
		_, err := RecoverDurableState(c.opts)
		if c.want == "" {
			// a string pid cannot be judged alive: the release goes through
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			continue
		}
		if dsKillCode(err) != DurableInvalid || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := os.Stat(filepath.Join(d, "state.lock.2")); err == nil {
			t.Fatalf("%s: a refused recovery must change nothing", c.name)
		}
	}
	// an unreadable lock released with the assertion
	d := dsKillLockDir(t, "{")
	if res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedUnreadable: true}); err != nil || !res.Released {
		t.Fatalf("unreadable: %+v %v", res, err)
	}
	// a corrupt fence set fails the recovery closed
	d = dsKillLockDir(t, dsKillDead("n1"))
	_ = os.WriteFile(filepath.Join(d, "state.fence"), []byte("x"), 0o600)
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: holder}); dsKillCode(err) != DurableCorrupt {
		t.Fatalf("corrupt fences: %v", err)
	}
}

func TestDsKillRecoverLegacyLock(t *testing.T) {
	holder := &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "state.lock"), []byte(dsKillDead("n1")), 0o600); err != nil {
		t.Fatal(err)
	}
	// without legacyLock the legacy lock blocks with a pointer to the flag
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: holder}); dsKillCode(err) != DurableInvalid || !strings.Contains(err.Error(), "legacy single-file") || !strings.Contains(err.Error(), "holder pid=999999999 host=gone nonce=n1") {
		t.Fatalf("pointer: %v", err)
	}
	for body, who := range map[string]string{"{": "unreadable holder record", `{"pid":1}`: "incomplete holder record", `{"st":"free"}`: "free holder record"} {
		dd := t.TempDir()
		_ = os.WriteFile(filepath.Join(dd, "state.lock"), []byte(body), 0o600)
		if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: dd, Force: true, ExpectedUnreadable: true}); err == nil || !strings.Contains(err.Error(), "("+who+")") {
			t.Fatalf("%s: %v", who, err)
		}
	}
	res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, LegacyLock: true, ExpectedHolder: holder})
	if err != nil || !res.Released || res.Reason != "released" || res.LockFile != filepath.Join(d, "state.lock") {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(d, "state.lock")); err == nil {
		t.Fatal("legacy lock must be moved")
	}
	es, _ := os.ReadDir(d)
	moved := false
	for _, e := range es {
		if strings.HasPrefix(e.Name(), "state.lock.legacy-recovered-") {
			moved = true
		}
	}
	if !moved {
		t.Fatal("legacy lock not renamed")
	}
	if fs, err := ReadDurableFences(d); err != nil || len(fs) != 1 || fs[0].Gen != 1 {
		t.Fatalf("fence %v %v", fs, err)
	}
	// legacyLock with no legacy file, and with a free one
	if res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: t.TempDir(), Force: true, LegacyLock: true, ExpectedUnreadable: true}); err != nil || res.Released || res.Reason != "not-held" || res.LockFile != "" {
		t.Fatalf("none: %+v %v", res, err)
	}
	dd := t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.lock"), []byte(`{"st":"free"}`), 0o600)
	if res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: dd, Force: true, LegacyLock: true, ExpectedUnreadable: true}); err != nil || res.Released || res.LockFile != filepath.Join(dd, "state.lock") {
		t.Fatalf("free: %+v %v", res, err)
	}
	// legacyLock while a held generation lock is the blocker
	dd = dsKillLockDir(t, dsKillDead("n1"))
	if _, err := RecoverDurableState(RecoverDurableStateOptions{Dir: dd, Force: true, LegacyLock: true, ExpectedHolder: holder}); err == nil || !strings.Contains(err.Error(), "the blocking lock is the generation lock") {
		t.Fatalf("generation blocker: %v", err)
	}
	// legacyLock with a free generation lock and a held legacy file is allowed
	dd = t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.lock.4"), []byte(`{"st":"free"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dd, "state.lock"), []byte(dsKillDead("n1")), 0o600)
	if res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: dd, Force: true, LegacyLock: true, ExpectedHolder: holder}); err != nil || !res.Released {
		t.Fatalf("free generation: %+v %v", res, err)
	}
	if fs, _ := ReadDurableFences(dd); len(fs) != 1 || fs[0].Gen != 5 {
		t.Fatalf("fence generation %v", fs)
	}
	// a free generation lock and no legacy file
	dd = t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.lock.4"), []byte(`{"st":"free"}`), 0o600)
	if res, err := RecoverDurableState(RecoverDurableStateOptions{Dir: dd, Force: true, ExpectedUnreadable: true}); err != nil || res.Released || res.LockFile != filepath.Join(dd, "state.lock.4") {
		t.Fatalf("free top: %+v %v", res, err)
	}
}

func TestDsKillRecoverValueDecodesTheHolder(t *testing.T) {
	for _, pid := range []any{float64(999999999), json.Number("999999999"), int(999999999), int64(999999999)} {
		d := dsKillLockDir(t, dsKillDead("n1"))
		res, err := RecoverDurableStateValue(d, map[string]any{"force": true, "expectedHolder": map[string]any{"host": "gone", "pid": pid, "nonce": "n1"}})
		if err != nil || !res.Released {
			t.Fatalf("%T: %+v %v", pid, res, err)
		}
	}
	d := dsKillLockDir(t, dsKillDead("n1"))
	if res, err := RecoverDurableStateValue(d, map[string]any{"force": true, "expectedHolder": "unreadable"}); dsKillCode(err) != DurableInvalid || res.Released {
		t.Fatalf("readable lock with unreadable asserted: %+v %v", res, err)
	}
	for _, opts := range []map[string]any{
		{"force": true, "expectedHolder": "readable"},
		{"force": true},
		{"force": false, "expectedHolder": "unreadable"},
		{"expectedHolder": "unreadable"},
		{"force": true, "expectedHolder": map[string]any{"host": "gone", "pid": json.Number("zz"), "nonce": "n1"}},
		{"force": true, "expectedHolder": map[string]any{"host": "gone", "pid": "1", "nonce": "n1"}},
		{"force": true, "expectedHolder": map[string]any{"host": "gone", "pid": 1.0, "nonce": ""}},
		{"force": true, "expectedHolder": map[string]any{"pid": 1.0, "nonce": "n"}},
	} {
		if _, err := RecoverDurableStateValue(t.TempDir(), opts); dsKillCode(err) != DurableInvalid {
			t.Fatalf("%v: %v", opts, err)
		}
	}
	// legacyLock is taken from the options
	dd := t.TempDir()
	_ = os.WriteFile(filepath.Join(dd, "state.lock"), []byte(dsKillDead("n1")), 0o600)
	if res, err := RecoverDurableStateValue(dd, map[string]any{"force": true, "legacyLock": true, "expectedHolder": map[string]any{"host": "gone", "pid": 999999999.0, "nonce": "n1"}}); err != nil || !res.Released {
		t.Fatalf("legacy: %+v %v", res, err)
	}
}

// TestDsKillRecoverCrashChild is the child body of the recovery crash tests (a no-op in a normal run).
func TestDsKillRecoverCrashChild(t *testing.T) {
	d := os.Getenv("PCA_DSK_DIR")
	if d == "" {
		return
	}
	_, err := RecoverDurableState(RecoverDurableStateOptions{Dir: d, Force: true, ExpectedHolder: &DurableLockHolder{Host: "gone", Pid: 999999999, Nonce: "n1"}})
	t.Fatalf("the process must have been killed: %v", err)
}

func TestDsKillRecoverCrashPoints(t *testing.T) {
	points := map[string]struct{ lock2, fence, lock3 bool }{
		"before-lock":        {false, false, false},
		"after-lock-temp":    {false, false, false},
		"after-lock":         {true, false, false},
		"after-fence-temp":   {true, false, false},
		"after-fence":        {true, true, false},
		"after-release-temp": {true, true, false},
		"after-release":      {true, true, true},
	}
	for point, want := range points {
		d := dsKillLockDir(t, dsKillDead("n1"))
		c := exec.Command(os.Args[0], "-test.run=^TestDsKillRecoverCrashChild$")
		c.Env = append(os.Environ(), "PCA_DSK_DIR="+d, "PCA_DURABLE_TEST=1", DurableRecoverCrashEnv+"="+point)
		err := c.Run()
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("%s: the child must die by SIGKILL, got %v", point, err)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("%s: the child must die by SIGKILL, got %v", point, err)
		}
		has := func(n string) bool { _, err := os.Stat(filepath.Join(d, n)); return err == nil }
		fence := false
		es, _ := os.ReadDir(d)
		for _, e := range es {
			if strings.HasPrefix(e.Name(), "state.fence.") && !strings.Contains(e.Name(), ".tmp-") {
				fence = true
			}
		}
		if has("state.lock.2") != want.lock2 || fence != want.fence || has("state.lock.3") != want.lock3 {
			t.Fatalf("%s: lock2=%v fence=%v lock3=%v", point, has("state.lock.2"), fence, has("state.lock.3"))
		}
	}
}
