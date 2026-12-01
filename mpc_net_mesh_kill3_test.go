package pca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestK11xMeshHooksNeedUnsafeFlag(t *testing.T) {
	base, _, _ := n2wMeshBase(t)
	for name, mod := range map[string]func(*MpcMeshConfig){
		"tamper":      func(c *MpcMeshConfig) { c.Tamper = func(int, []byte) [][]byte { return nil } },
		"before hello": func(c *MpcMeshConfig) { c.BeforeHello = func(int) {} },
	} {
		cfg := base
		mod(&cfg)
		if m, err := NewMpcMesh(cfg); m != nil || err == nil || err.Error() != "mesh: the test hooks require UnsafeTestHooks (test-only)" {
			t.Errorf("%s without the flag: %v %v", name, m, err)
		}
		cfg.UnsafeTestHooks = true
		if m, err := NewMpcMesh(cfg); m == nil || err != nil {
			t.Errorf("%s with the flag: %v %v", name, m, err)
		}
	}
}

func TestK11xMeshInboxFrameCapOfOneIsKept(t *testing.T) {
	base, _, _ := n2wMeshBase(t)
	base.MaxInboxFrames = 1
	m, err := NewMpcMesh(base)
	if err != nil {
		t.Fatal(err)
	}
	if m.maxFrm != 1 {
		t.Fatalf("maxFrm %d", m.maxFrm)
	}
}

// A peer certificate that is a PEM block but not a certificate is refused with the node named.
func TestK11xMeshPeerCertificateNotDER(t *testing.T) {
	base, _, certs := n2wMeshBase(t)
	cfg := base
	junk := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}))
	cfg.Nodes = []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: junk}}
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || !strings.HasPrefix(err.Error(), "mesh: node 1 certificate: ") {
		t.Fatalf("%v %v", m, err)
	}
}

// Only an ECDSA peer certificate gives the mesh a signature key for that node.
func TestK11xMeshNonECDSAPeerHasNoSigKey(t *testing.T) {
	base, _, certs := n2wMeshBase(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	cfg := base
	cfg.Nodes = []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: edPEM}, {ID: 2, CertPEM: certs[2]}}
	m, err := NewMpcMesh(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := m.pubKeys[1]; has {
		t.Fatal("an Ed25519 peer has no ECDSA key")
	}
	if m.pubKeys[2] == nil {
		t.Fatal("an ECDSA peer keeps its key")
	}
}

// The first missing peer (lowest id) is the one a connect timeout blames, and every missing peer is named.
func TestK11xMeshConnectTimeoutBlamesLowestMissingPeer(t *testing.T) {
	m := l12bMesh(5, 0, 1)
	m.connTO = -time.Second
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	m.cfg.Listener = ln
	e := mpcmWantAbort(t, m.Connect(), "timeout", 0)
	if !strings.Contains(e.Error(), "connect: no authenticated link from 0,1") {
		t.Fatalf("%v", e)
	}
}

// A peer that cannot be reached is dialled again until the deadline.
func TestK11xMeshDialRetriesUntilDeadline(t *testing.T) {
	g := mpcmSetup(t, 2)
	m1 := g.mesh(t, 1, nil, nil)
	_ = g.lns[0].Close()
	start := time.Now()
	m1.dial(0, start.Add(400*time.Millisecond))
	if el := time.Since(start); el < 350*time.Millisecond {
		t.Fatalf("dial gave up after %v", el)
	}
}

// A dial that attached the link reports that no retry is needed.
func TestK11xMeshDialOnceAttachedReportsDone(t *testing.T) {
	g := mpcmSetup(t, 2)
	m0 := g.mesh(t, 0, nil, nil)
	go m0.acceptLoop(g.lns[0])
	m1 := g.mesh(t, 1, nil, nil)
	if !m1.dialOnce(0, &g.nodes[0]) {
		t.Fatal("an attached dial is done")
	}
	m1.mu.Lock()
	attached := m1.links[0].conn != nil
	m1.mu.Unlock()
	if !attached {
		t.Fatal("the link is attached")
	}
}

// A second connection for a link that is already attached is closed and the first stays.
func TestK11xMeshAttachKeepsTheFirstConnection(t *testing.T) {
	m := l12bMesh(1, 0)
	l := m.links[0]
	a1, b1 := net.Pipe()
	a2, b2 := net.Pipe()
	t.Cleanup(func() { _ = a1.Close(); _ = b1.Close(); _ = a2.Close(); _ = b2.Close() })
	go func() { _, _ = io.Copy(io.Discard, b1) }()
	m.attach(l, a1)
	done := make(chan struct{})
	go func() { m.attach(l, a2); close(done) }()
	_ = b2.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if _, err := b2.Read(buf); err != io.EOF {
		t.Fatalf("the second connection is closed, got %v", err)
	}
	<-done
	m.mu.Lock()
	same := l.conn == net.Conn(a1)
	m.mu.Unlock()
	if !same {
		t.Fatal("the first connection stays attached")
	}
}

// k11xClock is a clock whose timers never fire by themselves: AfterFunc only counts the call and, when advance is set, moves time on.
type k11xClock struct {
	mu      sync.Mutex
	now     time.Time
	afters  int
	advance bool
}

func (c *k11xClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *k11xClock) AfterFunc(d time.Duration, fn func()) func() {
	c.mu.Lock()
	c.afters++
	if c.advance {
		c.now = c.now.Add(d)
		go fn()
	}
	c.mu.Unlock()
	return func() {}
}

func (c *k11xClock) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.afters
}

// A link that closes wakes a receive that is waiting on it.
func TestK11xMeshClosedLinkWakesPendingRecv(t *testing.T) {
	m := l12bMesh(1, 0)
	clk := &k11xClock{now: time.Unix(1000, 0)}
	m.clk = clk
	res := make(chan error, 1)
	go func() {
		_, err := m.Recv(0, "r", time.Hour)
		res <- err
	}()
	for i := 0; clk.count() == 0; i++ {
		if i > 5000 {
			t.Fatal("Recv never started waiting")
		}
		time.Sleep(time.Millisecond)
	}
	m.onClosed(m.links[0], "gone")
	select {
	case err := <-res:
		mpcmWantAbort(t, err, "disconnect", 0)
	case <-time.After(10 * time.Second):
		t.Fatal("a closed link did not wake the receive")
	}
}

// A receive with one nanosecond left still waits for its timer instead of timing out at once.
func TestK11xMeshRecvWithOneNanosecondLeftStillWaits(t *testing.T) {
	m := l12bMesh(1, 0)
	clk := &k11xClock{now: time.Unix(1000, 0), advance: true}
	m.clk = clk
	_, err := m.Recv(0, "r", time.Nanosecond)
	mpcmWantAbort(t, err, "timeout", 0)
	if clk.count() != 1 {
		t.Fatalf("the timer was armed %d times, want 1", clk.count())
	}
}

// An abort claim's detail is cut to 120 printable characters.
func TestK11xMeshAbortClaimDetailClip(t *testing.T) {
	m := l12bMesh(0, 1)
	c := m.parseAbortClaim(m.links[1], map[string]any{"detail": strings.Repeat("a", 130)})
	want := "[peer-abort] blamed=1 reporter=0: peer 1 reported an abort (unspecified, accuses no one, unverified) " + strings.Repeat("a", 120)
	if c.Error() != want {
		t.Fatalf("%v", c)
	}
}
