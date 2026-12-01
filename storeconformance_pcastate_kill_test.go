package pca

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- a configurable shared store double ---------------------------------------------------------------------------------

// l7pBack is one backend behind every handle it opens; each switch makes it wrong in exactly one way.
type l7pBack struct {
	mu       sync.Mutex
	last     map[string]int64
	norecord map[int64]bool // counters admitted without being remembered
	allNoRec bool           // nothing is remembered
	errAt    map[int64]bool // counters whose claim errors
	loseOnce bool           // the first claim commits, then its answer is lost
	failOpen int            // the Nth Open fails (1-based), 0 never
	hold     bool           // handles implement ClaimHold
	opens    int
	closes   int
	events   []string
}

func newL7pBack() *l7pBack {
	return &l7pBack{last: map[string]int64{}, norecord: map[int64]bool{}, errAt: map[int64]bool{}}
}

func (b *l7pBack) open() (StateStore, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.opens++
	if b.failOpen != 0 && b.opens == b.failOpen {
		return nil, errors.New("l7p: open refused")
	}
	h := &l7pHandle{b: b}
	if b.hold {
		return &l7pHoldHandle{h}, nil
	}
	return h, nil
}

func (b *l7pBack) wipe() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = map[string]int64{}
	return nil
}

func (b *l7pBack) conf(name string) StateStoreConformance {
	return StateStoreConformance{Name: name, Open: b.open, Shared: true, Durable: true, Rounds: 2, Copies: 4}
}

func (b *l7pBack) counts() (opens, closes int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.opens, b.closes
}

func (b *l7pBack) only(names ...string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, e := range b.events {
		for _, n := range names {
			if e == n {
				out = append(out, e)
			}
		}
	}
	return out
}

type l7pHandle struct{ b *l7pBack }

func (h *l7pHandle) Scope() string { return ScopeShared }

func (h *l7pHandle) Close() error {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	h.b.closes++
	return nil
}

func (h *l7pHandle) Claim(key string, counter int64) (ClaimResult, error) {
	b := h.b
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "claim:"+strconv.FormatInt(counter, 10))
	if b.errAt[counter] {
		return ClaimResult{}, errors.New("l7p: claim refused")
	}
	if last, ok := b.last[key]; ok && counter <= last {
		return ClaimResult{OK: false, LastCounter: &last}, nil
	}
	if !b.allNoRec && !b.norecord[counter] {
		b.last[key] = counter
	}
	if b.loseOnce {
		b.loseOnce = false
		return ClaimResult{}, errors.New("l7p: answer lost after commit")
	}
	return ClaimResult{OK: true}, nil
}

type l7pHoldHandle struct{ *l7pHandle }

func (h *l7pHoldHandle) HoldClaim(string) {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	h.b.events = append(h.b.events, "hold")
}

func (h *l7pHoldHandle) ReleaseClaim(string) {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	h.b.events = append(h.b.events, "release")
}

// ---- helpers ------------------------------------------------------------------------------------------------------------

func l7pCheck(t *testing.T, rep ConformanceReport, name string) ConformanceCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s check in:\n%s", name, rep)
	return ConformanceCheck{}
}

// TestL7pChild is the body of a child process of the tests below: it exits with a chosen code, or kills itself.
func TestL7pChild(t *testing.T) {
	m := os.Getenv("L7P_CHILD")
	switch {
	case m == "kill":
		self, _ := os.FindProcess(os.Getpid())
		_ = self.Kill()
		time.Sleep(time.Second)
		os.Exit(137)
	case strings.HasPrefix(m, "exit:"):
		n, _ := strconv.Atoi(strings.TrimPrefix(m, "exit:"))
		os.Exit(n)
	}
}

func l7pChild(mode string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestL7pChild$")
	cmd.Env = append(os.Environ(), "L7P_CHILD="+mode)
	return cmd
}

// l7pDouble stands in for the Worker: it records the config it is handed, writes the scripted result lines the child would have
// written, and returns a child that exits (or kills itself).
type l7pDouble struct {
	t     *testing.T
	mu    sync.Mutex
	cfgs  []pcaStateWorkerCfg
	lines func(name string) []pcaStateWorkerLine
	kill  func(name string) bool
}

func (d *l7pDouble) worker(cfgPath string) *exec.Cmd {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		d.t.Errorf("read worker cfg: %v", err)
		return l7pChild("exit:0")
	}
	var cfg pcaStateWorkerCfg
	if err := json.Unmarshal(raw, &cfg); err != nil {
		d.t.Errorf("parse worker cfg: %v", err)
	}
	name := strings.TrimSuffix(filepath.Base(cfg.Out), ".jsonl")
	d.mu.Lock()
	d.cfgs = append(d.cfgs, cfg)
	d.mu.Unlock()
	var buf bytes.Buffer
	if d.lines != nil {
		for _, ln := range d.lines(name) {
			enc, _ := json.Marshal(ln)
			buf.Write(enc)
			buf.WriteByte('\n')
		}
	}
	if buf.Len() > 0 {
		if err := os.WriteFile(cfg.Out, buf.Bytes(), 0o600); err != nil {
			d.t.Errorf("write worker lines: %v", err)
		}
	}
	mode := "exit:0"
	if d.kill != nil && d.kill(name) {
		mode = "kill"
	}
	return l7pChild(mode)
}

func (d *l7pDouble) got() []pcaStateWorkerCfg {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]pcaStateWorkerCfg(nil), d.cfgs...)
}

func l7pBare(c pcaStateWorkerCfg) pcaStateWorkerCfg {
	c.Fixture = ""
	c.Out = ""
	return c
}

func l7pFixtureFile(t *testing.T, dir string, n int) string {
	t.Helper()
	fx, err := makePcaStateFixture(n)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(fx)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func l7pWriteCfg(t *testing.T, dir string, cfg pcaStateWorkerCfg) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func l7pReadLines(t *testing.T, path string) []pcaStateWorkerLine {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []pcaStateWorkerLine
	for _, l := range strings.Split(string(raw), "\n") {
		if l == "" {
			continue
		}
		var ln pcaStateWorkerLine
		if err := json.Unmarshal([]byte(l), &ln); err != nil {
			t.Fatal(err)
		}
		out = append(out, ln)
	}
	return out
}

// l7pWorkerRun runs PcaStateWorkerMain in this process against the store double; out may be preset in cfg.
func l7pWorkerRun(t *testing.T, b *l7pBack, n int, cfg pcaStateWorkerCfg) (string, error) {
	t.Helper()
	dir := t.TempDir()
	cfg.Fixture = l7pFixtureFile(t, dir, n)
	if cfg.Out == "" {
		cfg.Out = filepath.Join(dir, "out.jsonl")
	}
	if cfg.Mode == "" {
		cfg.Mode = "race"
	}
	return cfg.Out, PcaStateWorkerMain(l7pWriteCfg(t, dir, cfg), b.open)
}

func l7pBreakTmp(t *testing.T) {
	t.Helper()
	bad := filepath.Join(t.TempDir(), "gone")
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, bad)
	}
}

// ---- fixture and presentation -------------------------------------------------------------------------------------------

func TestL7pFixtureParseRefusesAnythingButAnObject(t *testing.T) {
	for _, g := range []string{`[1]`, `"s"`, `{`} {
		fx := &pcaStateFixture{Grant: json.RawMessage(g)}
		if err := fx.parse(); err == nil || err.Error() != "pca-state fixture: unreadable grant" {
			t.Fatalf("grant %s: %v", g, err)
		}
	}
	ok := &pcaStateFixture{Grant: json.RawMessage(`{"id":"g"}`)}
	if err := ok.parse(); err != nil || ok.grant["id"] != "g" {
		t.Fatalf("an object grant was refused: %v", err)
	}
}

func TestL7pPresentSendsProvenanceOnlyWhenKnown(t *testing.T) {
	fx := &pcaStateFixture{Headers: []string{"H1", "H2", "H3"}, Provenance: []string{"P1", ""}}
	var pca []string
	var prov [][]string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pca = append(pca, r.Header.Get(PCAHeader))
		prov = append(prov, r.Header.Values(ProvenanceHeader))
		w.WriteHeader(http.StatusNoContent)
	})
	for c := int64(1); c <= 3; c++ {
		if o := fx.present(h, c); o != psAdmitted {
			t.Fatalf("counter %d: %s", c, o)
		}
	}
	if strings.Join(pca, ",") != "H1,H2,H3" {
		t.Fatalf("proof headers: %v", pca)
	}
	if len(prov[0]) != 1 || prov[0][0] != "P1" {
		t.Fatalf("counter 1 lost its provenance: %v", prov[0])
	}
	if len(prov[1]) != 0 {
		t.Fatalf("an empty provenance was sent: %v", prov[1])
	}
	if len(prov[2]) != 0 {
		t.Fatalf("a missing provenance was sent: %v", prov[2])
	}
}

func TestL7pPresentDeniedTextIsCutPast600(t *testing.T) {
	long := strings.Repeat("y", 601)
	for _, tc := range []struct{ body, want string }{
		{"no", "500 no"},
		{long[:600], "500 " + long[:600]},
		{long, "500 " + long[:600] + "..."},
	} {
		fx := &pcaStateFixture{Headers: []string{"H1"}}
		body := tc.body
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(body))
		})
		if o := fx.present(h, 1); o != psError {
			t.Fatalf("outcome %s", o)
		}
		if got := fmt.Sprint(fx.denied.Load()); got != tc.want {
			t.Fatalf("len %d: %q", len(body), got)
		}
	}
}

// ---- the run ------------------------------------------------------------------------------------------------------------

func TestL7pRunConfigurationSelectionAndDurability(t *testing.T) {
	rep := RunPcaStateConformance(PcaStateConformance{})
	if len(rep.Checks) != 1 || rep.Checks[0] != (ConformanceCheck{Name: "configuration", Status: "fail", Note: "Open is required"}) {
		t.Fatalf("%+v", rep.Checks)
	}
	b := newL7pBack()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Tests: []string{"claim-burst"}}
	rep = RunPcaStateConformance(c)
	if len(rep.Checks) != 1 || rep.Checks[0].Name != "claim-burst" || rep.Checks[0].Status != "pass" {
		t.Fatalf("a selected check, and only it, runs:\n%s", rep)
	}
	c.Tests = []string{"claim-durability"}
	rep = RunPcaStateConformance(c)
	if len(rep.Checks) != 1 || rep.Checks[0].Name != "claim-durability" || rep.Checks[0].Status != "pass" {
		t.Fatalf("a durable store is checked for durability:\n%s", rep)
	}
}

func TestL7pOneInstanceReportsAnOpenFailure(t *testing.T) {
	b := newL7pBack()
	b.failOpen = 1
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Tests: []string{"one-instance"}}
	got := l7pCheck(t, RunPcaStateConformance(c), "one-instance")
	if got.Status != "fail" || got.Note != "Open: l7p: open refused" {
		t.Fatalf("%+v", got)
	}
}

// ---- worker main --------------------------------------------------------------------------------------------------------

func TestL7pWorkerMainRoundsAndCounters(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  pcaStateWorkerCfg
		want []pcaStateWorkerLine
	}{
		{"no rounds still runs one", pcaStateWorkerCfg{Rounds: 0, Copies: 1, Instances: 1}, []pcaStateWorkerLine{{Counter: 1, Admitted: 1}}},
		{"one round is one", pcaStateWorkerCfg{Rounds: 1, Copies: 1, Instances: 1}, []pcaStateWorkerLine{{Counter: 1, Admitted: 1}}},
		{"counters follow the round", pcaStateWorkerCfg{Rounds: 3, Copies: 1, Instances: 1}, []pcaStateWorkerLine{{Counter: 1, Admitted: 1}, {Counter: 2, Admitted: 1}, {Counter: 3, Admitted: 1}}},
		{"a fixed counter is kept", pcaStateWorkerCfg{Rounds: 2, Counter: 2, Copies: 1, Instances: 1}, []pcaStateWorkerLine{{Counter: 2, Admitted: 1}, {Counter: 2, Replays: 1}}},
	} {
		out, err := l7pWorkerRun(t, newL7pBack(), 3, tc.cfg)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := l7pReadLines(t, out)
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestL7pWorkerMainWaitsForEachRoundOrigin(t *testing.T) {
	dir := t.TempDir()
	fxFile := l7pFixtureFile(t, dir, 2)
	origin := time.Now().UnixMilli() + 100
	cfgPath := l7pWriteCfg(t, dir, pcaStateWorkerCfg{Fixture: fxFile, Out: filepath.Join(dir, "out.jsonl"), Mode: "race", Rounds: 2, Copies: 1, Instances: 1, RoundMs: 300, Origin: origin})
	start := time.Now()
	if err := PcaStateWorkerMain(cfgPath, newL7pBack().open); err != nil {
		t.Fatal(err)
	}
	// the second round is due 300 ms after the first, which is due 100 ms from the start
	if el := time.Since(start); el < 350*time.Millisecond {
		t.Fatalf("the rounds did not wait for their origin: %v", el)
	}
}

func TestL7pWorkerMainReturnsARecordFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /dev/full")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}
	_, err := l7pWorkerRun(t, newL7pBack(), 3, pcaStateWorkerCfg{Out: "/dev/full", Rounds: 3, Copies: 1, Instances: 1})
	if err == nil {
		t.Fatal("a result line that could not be written was not reported")
	}
}

func TestL7pWorkerMainClosesItsStoresAndItsOutput(t *testing.T) {
	b := newL7pBack()
	out := filepath.Join(t.TempDir(), "out.jsonl")
	old := debug.SetGCPercent(-1) // no finalizer may close the file behind the test's back
	defer debug.SetGCPercent(old)
	if _, err := l7pWorkerRun(t, b, 2, pcaStateWorkerCfg{Out: out, Rounds: 1, Copies: 1, Instances: 2}); err != nil {
		t.Fatal(err)
	}
	if opens, closes := b.counts(); opens != 2 || closes != 2 {
		t.Fatalf("opens %d, closes %d (want 2 and 2)", opens, closes)
	}
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		return
	}
	target, err := filepath.EvalSymlinks(out)
	if err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir("/proc/self/fd")
	for _, e := range ents {
		if tgt, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && tgt == target {
			t.Fatalf("the output file is still open as fd %s", e.Name())
		}
	}
}

// ---- running one child --------------------------------------------------------------------------------------------------

func TestL7pRunWorkerReportsAConfigWriteFailure(t *testing.T) {
	c := PcaStateConformance{}
	_, err := c.psRunWorker(filepath.Join(t.TempDir(), "missing"), "x", pcaStateWorkerCfg{})
	if err == nil {
		t.Fatal("a config that could not be written was not reported")
	}
}

func TestL7pRunWorkerReportsAChildThatCannotStart(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-such-binary")
	c := PcaStateConformance{Worker: func(string) *exec.Cmd { return exec.Command(missing) }}
	if _, err := c.psRunWorker(dir, "x", pcaStateWorkerCfg{}); err == nil {
		t.Fatal("a child that cannot start was not reported")
	}
}

func TestL7pRunWorkerKilledMeansEndedBySignal(t *testing.T) {
	win := runtime.GOOS == "windows"
	for _, tc := range []struct {
		mode string
		want bool
	}{
		{"exit:0", false},
		{"exit:2", false},
		{"exit:1", win},
		{"exit:137", win},
		{"kill", true},
	} {
		mode := tc.mode
		c := PcaStateConformance{Worker: func(string) *exec.Cmd { return l7pChild(mode) }}
		run, err := c.psRunWorker(t.TempDir(), "x", pcaStateWorkerCfg{})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if run.killed != tc.want {
			t.Fatalf("%s: killed=%v want %v", mode, run.killed, tc.want)
		}
	}
}

// ---- the temporary directory --------------------------------------------------------------------------------------------

func TestL7pFixtureFileReportsAMissingTempDir(t *testing.T) {
	l7pBreakTmp(t)
	c := PcaStateConformance{}
	dir, file, err := c.psFixtureFile(1)
	if err == nil || dir != "" || file != "" {
		t.Fatalf("dir %q file %q err %v", dir, file, err)
	}
}

func TestL7pFixtureFileKeepsTheFixture(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	t.Setenv("TMP", base)
	t.Setenv("TEMP", base)
	c := PcaStateConformance{}
	dir, file, err := c.psFixtureFile(2)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if file != dir+"/fixture.json" {
		t.Fatalf("file %q dir %q", file, dir)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
}

// ---- the processes check ------------------------------------------------------------------------------------------------

func l7pHealthyLines(name string) []pcaStateWorkerLine {
	var out []pcaStateWorkerLine
	for r := int64(1); r <= 2; r++ {
		ln := pcaStateWorkerLine{Counter: r, Replays: 1}
		if name == "p0" {
			ln = pcaStateWorkerLine{Counter: r, Admitted: 1}
		}
		out = append(out, ln)
	}
	return out
}

func l7pProcesses(t *testing.T, processes int, worker func(string) *exec.Cmd) ConformanceCheck {
	t.Helper()
	b := newL7pBack()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Processes: processes, Worker: worker, Tests: []string{"processes"}}
	c.Rounds, c.Copies = 2, 3
	return l7pCheck(t, RunPcaStateConformance(c), "processes")
}

func TestL7pProcessesHandsEachChildItsRaceConfig(t *testing.T) {
	d := &l7pDouble{t: t, lines: l7pHealthyLines}
	got := l7pProcesses(t, 2, d.worker)
	if got.Status != "pass" || got.Note != "2 processes x 2 instances x 3 copies per round" {
		t.Fatalf("%+v", got)
	}
	cfgs := d.got()
	if len(cfgs) != 2 || cfgs[0].Origin <= 0 || cfgs[0].Origin != cfgs[1].Origin {
		t.Fatalf("%+v", cfgs)
	}
	want := pcaStateWorkerCfg{Mode: "race", Rounds: 2, RoundMs: 150, Copies: 3, Instances: 2, Origin: cfgs[0].Origin}
	for _, cfg := range cfgs {
		if l7pBare(cfg) != want {
			t.Fatalf("%+v want %+v", l7pBare(cfg), want)
		}
	}
}

func TestL7pProcessesDefaultsToThreeChildren(t *testing.T) {
	d := &l7pDouble{t: t, lines: l7pHealthyLines}
	got := l7pProcesses(t, 0, d.worker)
	if got.Status != "pass" || got.Note != "3 processes x 2 instances x 3 copies per round" || len(d.got()) != 3 {
		t.Fatalf("%+v with %d children", got, len(d.got()))
	}
}

func TestL7pProcessesFailures(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-binary")
	got := l7pProcesses(t, 2, func(string) *exec.Cmd { return exec.Command(missing) })
	if got.Status != "fail" || !strings.HasPrefix(got.Note, "process 0: ") {
		t.Fatalf("a child that cannot start: %+v", got)
	}
	d := &l7pDouble{t: t}
	if got = l7pProcesses(t, 2, d.worker); got.Status != "fail" || got.Note != "process 0 did not finish its 2 rounds (0 recorded)" {
		t.Fatalf("a child without its lines: %+v", got)
	}
	d = &l7pDouble{t: t, lines: l7pHealthyLines, kill: func(n string) bool { return n == "p0" }}
	if got = l7pProcesses(t, 2, d.worker); got.Status != "fail" || got.Note != "process 0 did not finish its 2 rounds (2 recorded)" {
		t.Fatalf("a killed child with all its lines: %+v", got)
	}
	d = &l7pDouble{t: t, lines: func(name string) []pcaStateWorkerLine {
		if name == "p0" {
			return []pcaStateWorkerLine{{Counter: 1, Admitted: 1}, {Counter: 2, Admitted: 1}}
		}
		return []pcaStateWorkerLine{{Counter: 1, Admitted: 1}, {Counter: 2, Replays: 1}}
	}}
	if got = l7pProcesses(t, 2, d.worker); got.Status != "fail" || got.Note != "round 1: 2 admissions across 2 processes (want exactly 1)" {
		t.Fatalf("a round admitted twice: %+v", got)
	}
}

func TestL7pProcessesRemovesItsDirectory(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	t.Setenv("TMP", base)
	t.Setenv("TEMP", base)
	d := &l7pDouble{t: t}
	if got := l7pProcesses(t, 1, d.worker); got.Status != "fail" {
		t.Fatalf("%+v", got)
	}
	ents, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "pcasc-pstate-") {
			t.Fatalf("the fixture directory %s was left behind", e.Name())
		}
	}
}

func TestL7pProcessesAndCrashReportAMissingTempDir(t *testing.T) {
	l7pBreakTmp(t)
	d := &l7pDouble{t: t}
	got := l7pProcesses(t, 1, d.worker)
	if got.Status != "fail" || !strings.Contains(got.Note, "pcasc-pstate-") || len(d.got()) != 0 {
		t.Fatalf("processes: %+v, %d children", got, len(d.got()))
	}
	b := newL7pBack()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Worker: d.worker, Tests: []string{"crash-after-claim"}}
	got = l7pCheck(t, RunPcaStateConformance(c), "crash-after-claim")
	if got.Status != "fail" || !strings.Contains(got.Note, "pcasc-pstate-") || len(d.got()) != 0 {
		t.Fatalf("crash: %+v, %d children", got, len(d.got()))
	}
}

// ---- crash after claim, in process --------------------------------------------------------------------------------------

func l7pCrash(t *testing.T, b *l7pBack, restart func() error) ConformanceCheck {
	t.Helper()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Tests: []string{"crash-after-claim"}}
	c.Restart = restart
	return l7pCheck(t, RunPcaStateConformance(c), "crash-after-claim")
}

func TestL7pCrashAfterClaimHealthyStore(t *testing.T) {
	b := newL7pBack()
	b.errAt[3] = true // only counters 1 and 2 are ever presented
	restarts := 0
	got := l7pCrash(t, b, func() error { restarts++; return nil })
	if got.Status != "pass" || restarts != 1 {
		t.Fatalf("%+v restarts %d", got, restarts)
	}
	if opens, closes := b.counts(); opens != 2 || closes != 2 {
		t.Fatalf("opens %d closes %d (want 2 and 2)", opens, closes)
	}
}

func TestL7pCrashAfterClaimNamesTheWrongStep(t *testing.T) {
	b := newL7pBack()
	b.loseOnce = true
	got := l7pCrash(t, b, nil)
	if got.Status != "fail" || got.Note != "in process: admitted=error, same proof after the instance died=replay, next counter=admitted" {
		t.Fatalf("a lost first answer: %+v", got)
	}
	b = newL7pBack()
	got = l7pCrash(t, b, b.wipe)
	if got.Status != "fail" || got.Note != "in process: admitted=admitted, same proof after the instance died=admitted, next counter=admitted" {
		t.Fatalf("a store that forgets: %+v", got)
	}
	b = newL7pBack()
	b.errAt[2] = true
	got = l7pCrash(t, b, nil)
	if got.Status != "fail" || got.Note != "in process: admitted=admitted, same proof after the instance died=replay, next counter=error" {
		t.Fatalf("a store that refuses the next counter: %+v", got)
	}
}

func TestL7pCrashAfterClaimReportsRestartAndOpenFailures(t *testing.T) {
	b := newL7pBack()
	got := l7pCrash(t, b, func() error { return errors.New("l7p restart refused") })
	if got.Status != "fail" || got.Note != "Restart: l7p restart refused" {
		t.Fatalf("%+v", got)
	}
	if _, closes := b.counts(); closes != 1 {
		t.Fatalf("the abandoned handle was not closed after a failed restart: %d", closes)
	}
	b = newL7pBack()
	b.failOpen = 1
	if got = l7pCrash(t, b, nil); got.Status != "fail" || got.Note != "Open: l7p: open refused" {
		t.Fatalf("first open: %+v", got)
	}
	b = newL7pBack()
	b.failOpen = 2
	got = l7pCrash(t, b, nil)
	if got.Status != "fail" || got.Note != "Open: l7p: open refused" {
		t.Fatalf("second open: %+v", got)
	}
	if _, closes := b.counts(); closes != 1 {
		t.Fatalf("the first handle was not closed after the second open failed: %d", closes)
	}
}

// ---- crash after claim, child processes ---------------------------------------------------------------------------------

func l7pCrashWorkers(t *testing.T, d *l7pDouble) (ConformanceCheck, int) {
	t.Helper()
	b := newL7pBack()
	restarts := 0
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Worker: d.worker, Tests: []string{"crash-after-claim"}}
	c.Restart = func() error { restarts++; return nil }
	return l7pCheck(t, RunPcaStateConformance(c), "crash-after-claim"), restarts
}

func l7pGoodCrashLines(name string) []pcaStateWorkerLine {
	switch name {
	case "a":
		return []pcaStateWorkerLine{{Counter: 3, Admitted: 1}}
	case "b":
		return []pcaStateWorkerLine{{Counter: 3, Replays: 1}}
	case "c":
		return []pcaStateWorkerLine{{Counter: 4, Admitted: 1}}
	}
	return nil
}

func TestL7pCrashAfterClaimChildConfigs(t *testing.T) {
	d := &l7pDouble{t: t, lines: l7pGoodCrashLines, kill: func(n string) bool { return n == "a" }}
	got, restarts := l7pCrashWorkers(t, d)
	if got.Status != "pass" || restarts != 2 {
		t.Fatalf("%+v restarts %d", got, restarts)
	}
	cfgs := d.got()
	want := []pcaStateWorkerCfg{
		{Mode: "admit-then-die", Counter: 3, Copies: 1, Instances: 1},
		{Mode: "race", Counter: 3, Rounds: 1, Copies: 1, Instances: 1},
		{Mode: "race", Counter: 4, Rounds: 1, Copies: 1, Instances: 1},
	}
	if len(cfgs) != 3 {
		t.Fatalf("%d children: %+v", len(cfgs), cfgs)
	}
	for i := range want {
		if l7pBare(cfgs[i]) != want[i] {
			t.Fatalf("child %d: %+v want %+v", i, l7pBare(cfgs[i]), want[i])
		}
	}
}

func TestL7pCrashAfterClaimChildVerdict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kill   bool
		a, b   []pcaStateWorkerLine
		c      []pcaStateWorkerLine
		killed bool
		ka     int
		ra, rr int
		fa     int
	}{
		{"not killed", false, l7pGoodCrashLines("a"), l7pGoodCrashLines("b"), l7pGoodCrashLines("c"), false, 1, 0, 1, 1},
		{"nothing admitted before death", true, nil, l7pGoodCrashLines("b"), l7pGoodCrashLines("c"), true, 0, 0, 1, 1},
		{"the retry is admitted", true, l7pGoodCrashLines("a"), []pcaStateWorkerLine{{Counter: 3, Admitted: 1, Replays: 1}}, l7pGoodCrashLines("c"), true, 1, 1, 1, 1},
		{"the retry is not a replay", true, l7pGoodCrashLines("a"), nil, l7pGoodCrashLines("c"), true, 1, 0, 0, 1},
		{"the next counter is not admitted", true, l7pGoodCrashLines("a"), l7pGoodCrashLines("b"), nil, true, 1, 0, 1, 0},
	} {
		tc := tc
		d := &l7pDouble{t: t, kill: func(n string) bool { return tc.kill && n == "a" }, lines: func(n string) []pcaStateWorkerLine {
			switch n {
			case "a":
				return tc.a
			case "b":
				return tc.b
			}
			return tc.c
		}}
		got, _ := l7pCrashWorkers(t, d)
		want := fmt.Sprintf("child process: killed=%v admitted before death=%d, retry admitted %d (replays %d), next counter admitted %d", tc.killed, tc.ka, tc.ra, tc.rr, tc.fa)
		if got.Status != "fail" || got.Note != want {
			t.Fatalf("%s: %+v want %q", tc.name, got, want)
		}
		if len(d.got()) != 3 {
			t.Fatalf("%s: %d children ran", tc.name, len(d.got()))
		}
	}
}

// ---- retry after timeout ------------------------------------------------------------------------------------------------

func l7pRetry(t *testing.T, b *l7pBack) ConformanceCheck {
	t.Helper()
	c := PcaStateConformance{StateStoreConformance: b.conf("l7p"), Tests: []string{"retry-after-timeout"}}
	return l7pCheck(t, RunPcaStateConformance(c), "retry-after-timeout")
}

func TestL7pRetryAfterTimeoutHealthyStore(t *testing.T) {
	b := newL7pBack()
	if got := l7pRetry(t, b); got.Status != "pass" {
		t.Fatalf("%+v", got)
	}
	if opens, closes := b.counts(); opens != 2 || closes != 2 {
		t.Fatalf("opens %d closes %d (want 2 and 2)", opens, closes)
	}
	// the in-flight claim reaches the store after the retry's, and both are claims of counter 3
	if got := fmt.Sprint(b.only("claim:3")); got != "[claim:3 claim:3]" {
		t.Fatalf("claims of counter 3: %s", got)
	}
}

func TestL7pRetryAfterTimeoutTellsTheStoreWhichClaimerItHolds(t *testing.T) {
	b := newL7pBack()
	b.hold = true
	if got := l7pRetry(t, b); got.Status != "pass" {
		t.Fatalf("%+v", got)
	}
	if got := fmt.Sprint(b.only("hold", "release", "claim:3")); got != "[hold claim:3 release claim:3]" {
		t.Fatalf("sequence: %s", got)
	}
}

func TestL7pRetryAfterTimeoutCatchesAStoreThatForgets(t *testing.T) {
	b := newL7pBack()
	b.allNoRec = true
	got := l7pRetry(t, b)
	if got.Status != "fail" || got.Note != "lost answer: first=error (want error), retry=admitted (want replay), next counter=admitted (want admitted)" {
		t.Fatalf("%+v", got)
	}
}

func TestL7pRetryAfterTimeoutCatchesADoubleAdmissionInFlight(t *testing.T) {
	b := newL7pBack()
	b.norecord[3] = true
	got := l7pRetry(t, b)
	if got.Status != "fail" || got.Note != "in-flight retry: 2 admitted of 2 (want exactly 1)" {
		t.Fatalf("%+v", got)
	}
}
