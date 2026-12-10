//go:build linux

package otelrecv

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary doubles as the client of the cross-account tests: run
// with HAWKBELL_PEER_HELPER it connects (or posts) to the address given and
// waits for a line on stdin before it exits.
func TestMain(m *testing.M) {
	if addr := os.Getenv("HAWKBELL_PEER_HELPER"); addr != "" {
		os.Exit(peerHelper(addr, os.Getenv("HAWKBELL_PEER_POST")))
	}
	os.Exit(m.Run())
}

func peerHelper(addr, post string) int {
	if post != "" {
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
		resp, err := c.Post("http://"+addr+"/v1/logs", "application/json", strings.NewReader(post))
		if err != nil {
			os.Stdout.WriteString("ERR " + err.Error() + "\n")
			return 1
		}
		resp.Body.Close()
		os.Stdout.WriteString("POSTED " + strconv.Itoa(resp.StatusCode) + "\n")
		return 0
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		os.Stdout.WriteString("ERR " + err.Error() + "\n")
		return 1
	}
	defer c.Close()
	os.Stdout.WriteString("READY\n")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	return 0
}

// asOtherAccount runs the test binary as uid/gid 1000 from a copy every
// account can execute (the build directory is root's own). It skips when
// that is not possible here.
func asOtherAccount(t *testing.T, env ...string) *exec.Cmd {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("running a client as another account needs root")
	}
	dir, err := os.MkdirTemp("", "hb-peer-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Skip(err)
	}
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Skip(err)
	}
	defer src.Close()
	bin := filepath.Join(dir, "client.test")
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Skip(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		t.Skip(err)
	}
	dst.Close()
	cmd := exec.Command(bin)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "NO_PROXY=127.0.0.1,localhost"}, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	return cmd
}

func endsOf(t *testing.T, c net.Conn) (local, remote netip.AddrPort) {
	t.Helper()
	la, ok1 := c.LocalAddr().(*net.TCPAddr)
	ra, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		t.Fatalf("not TCP: %v %v", c.LocalAddr(), c.RemoteAddr())
	}
	return la.AddrPort(), ra.AddrPort()
}

// accept dials ln from this process and returns both ends.
func connected(t *testing.T, network, addr string) (client, server net.Conn, ln net.Listener) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("listen %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	client, err = net.Dial(network, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return client, server, ln
}

func TestPeerUIDOwnConnection(t *testing.T) {
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(c.network, func(t *testing.T) {
			_, server, _ := connected(t, c.network, c.addr)
			local, remote := endsOf(t, server)
			uid, ok := peerUID(local, remote)
			if !ok || uid != uint32(os.Getuid()) {
				t.Fatalf("own connection: uid=%d ok=%v, want %d", uid, ok, os.Getuid())
			}
			// The server's own end is not a client end of a connection to
			// it: asking the other way round finds no such socket.
			if uid, ok := peerUID(remote, local); ok && uid != uint32(os.Getuid()) {
				t.Errorf("reversed question answered with uid %d", uid)
			}
		})
	}
}

// A socket's owner is what the kernel reports, not the process that asks:
// root can give a socket inode another owner, which stands in for another
// account's client without a second process.
func TestPeerUIDReportsTheSocketsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown of a socket needs root")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) { e = unix.Fchown(int(fd), 4242, 4242) }); err != nil {
			return err
		}
		return e
	}}
	c, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if uid, ok := peerUID(endsOf(t, s)); !ok || uid != 4242 {
		t.Fatalf("uid=%d ok=%v, want 4242", uid, ok)
	}
}

// A client run by another account, in another process.
func TestPeerUIDOtherAccount(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cmd := asOtherAccount(t, "HAWKBELL_PEER_HELPER="+ln.Addr().String())
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "READY\n" {
		t.Fatalf("helper: %q", line)
	}
	if uid, ok := peerUID(endsOf(t, s)); !ok || uid != 1000 {
		t.Fatalf("client of uid 1000: uid=%d ok=%v", uid, ok)
	}
}

// A client that closed its end is nobody's: the kernel keeps the socket
// without an owner, and its uid 0 must not read as root.
func TestPeerUIDClosedClientIsUnknown(t *testing.T) {
	for _, reset := range []bool{false, true} {
		t.Run("reset="+strconv.FormatBool(reset), func(t *testing.T) {
			client, server, _ := connected(t, "tcp4", "127.0.0.1:0")
			local, remote := endsOf(t, server)
			if reset {
				client.(*net.TCPConn).SetLinger(0)
			}
			client.Close()
			server.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = server.Read(make([]byte, 1)) // EOF or reset: the close has arrived
			if uid, ok := peerUID(local, remote); ok {
				t.Fatalf("closed client reported as uid %d", uid)
			}
		})
	}
}

// When the connection is gone the kernel answers an exact lookup with a
// socket listening on the client's old port, if there is one; that socket
// must not be taken for the client.
func TestPeerUIDListenerOnTheClientsPort(t *testing.T) {
	client, server, _ := connected(t, "tcp4", "127.0.0.1:0")
	local, remote := endsOf(t, server)
	client.(*net.TCPConn).SetLinger(0)
	client.Close()
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = server.Read(make([]byte, 1))
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
	}}
	l2, err := lc.Listen(t.Context(), "tcp4", remote.String())
	if err != nil {
		t.Skipf("cannot listen on the client's old port: %v", err)
	}
	defer l2.Close()
	if uid, ok := peerUID(local, remote); ok {
		t.Fatalf("listener on the client's port reported as the client (uid %d)", uid)
	}
}

func TestPeerUIDMixedFamilies(t *testing.T) {
	if _, ok := peerUID(netip.MustParseAddrPort("127.0.0.1:4319"), netip.MustParseAddrPort("[::1]:50000")); ok {
		t.Error("IPv4 server end with an IPv6 client end answered")
	}
	if _, ok := peerUID(netip.AddrPort{}, netip.MustParseAddrPort("127.0.0.1:50000")); ok {
		t.Error("invalid address answered")
	}
}

// diagMsg builds a kernel answer for diagAnswer.
func diagMsg(typ uint16, family, state uint8, addrs []byte, uid, inode uint32, extra int) []byte {
	b := make([]byte, nlHdrLen+diagMsgLen+extra)
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	m := b[nlHdrLen:]
	m[0], m[1] = family, state
	copy(m[4:], addrs)
	binary.NativeEndian.PutUint32(m[64:], uid)
	binary.NativeEndian.PutUint32(m[68:], inode)
	return b
}

func TestDiagAnswerHostile(t *testing.T) {
	var id [diagSockIDLen]byte
	putSockID(id[:], netip.MustParseAddr("127.0.0.1"), 50000, netip.MustParseAddr("127.0.0.1"), 4319)
	addrs := id[:diagAddrsLen]
	other := append([]byte(nil), addrs...)
	other[1] ^= 1 // another destination port
	const established = 1
	good := diagMsg(sockDiagByFamily, unix.AF_INET, established, addrs, 1000, 77, 8)
	if uid, ok := diagAnswer(good, unix.AF_INET, addrs); !ok || uid != 1000 {
		t.Fatalf("well-formed answer: uid=%d ok=%v", uid, ok)
	}
	short := diagMsg(sockDiagByFamily, unix.AF_INET, established, addrs, 1000, 77, 0)
	binary.NativeEndian.PutUint32(short[0:], uint32(len(short)+100)) // claims more than was read
	tiny := diagMsg(sockDiagByFamily, unix.AF_INET, established, addrs, 1000, 77, 0)
	binary.NativeEndian.PutUint32(tiny[0:], 20) // claims less than one message
	bad := map[string][]byte{
		"empty":               nil,
		"header only":         good[:nlHdrLen],
		"truncated message":   good[:nlHdrLen+diagMsgLen-1],
		"length beyond read":  short,
		"length below one":    tiny,
		"error message":       diagMsg(unix.NLMSG_ERROR, unix.AF_INET, established, addrs, 1000, 77, 0),
		"done message":        diagMsg(unix.NLMSG_DONE, unix.AF_INET, established, addrs, 1000, 77, 0),
		"other family":        diagMsg(sockDiagByFamily, unix.AF_INET6, established, addrs, 1000, 77, 0),
		"other ends":          diagMsg(sockDiagByFamily, unix.AF_INET, established, other, 1000, 77, 0),
		"listening socket":    diagMsg(sockDiagByFamily, unix.AF_INET, tcpStateListen, addrs, 1000, 77, 0),
		"closed socket":       diagMsg(sockDiagByFamily, unix.AF_INET, tcpStateClose, addrs, 1000, 77, 0),
		"no inode (orphaned)": diagMsg(sockDiagByFamily, unix.AF_INET, 5, addrs, 0, 0, 0),
	}
	for name, msg := range bad {
		if uid, ok := diagAnswer(msg, unix.AF_INET, addrs); ok {
			t.Errorf("%s: accepted as uid %d", name, uid)
		}
	}
	if _, ok := diagAnswer(good, unix.AF_INET, addrs[:10]); ok {
		t.Error("question of the wrong size accepted")
	}
	// Random bytes, and random corruption of the good answer: never a
	// panic, and an answer only when the ends and family still match.
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 20000; i++ {
		var msg []byte
		if i%2 == 0 {
			msg = make([]byte, rng.IntN(2*(nlHdrLen+diagMsgLen)))
			for j := range msg {
				msg[j] = byte(rng.Uint32())
			}
		} else {
			msg = bytes.Clone(good)
			for k := 0; k < 1+rng.IntN(4); k++ {
				msg[rng.IntN(len(msg))] = byte(rng.Uint32())
			}
		}
		if _, ok := diagAnswer(msg, unix.AF_INET, addrs); ok {
			if len(msg) < nlHdrLen+diagMsgLen || string(msg[nlHdrLen+4:nlHdrLen+4+diagAddrsLen]) != string(addrs) || msg[nlHdrLen] != unix.AF_INET {
				t.Fatalf("accepted an answer about another socket: % x", msg)
			}
		}
	}
}

func BenchmarkPeerUID(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	local, remote := s.LocalAddr().(*net.TCPAddr).AddrPort(), s.RemoteAddr().(*net.TCPAddr).AddrPort()
	for b.Loop() {
		if _, ok := peerUID(local, remote); !ok {
			b.Fatal("lookup failed")
		}
	}
}

// A batch posted to a running receiver by another account's process is
// marked with that account, not the receiver's.
func TestReceiverMarksAnotherAccountsPost(t *testing.T) {
	var c collector
	r := New(Options{Emit: c.emit})
	base, stop := runReceiver(t, r)
	cmd := asOtherAccount(t, "HAWKBELL_PEER_HELPER="+strings.TrimPrefix(base, "http://"), "HAWKBELL_PEER_POST="+string(hookRunBody))
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skip(err)
		}
		t.Fatalf("client: %v %s", err, out)
	}
	if string(out) != "POSTED 200\n" {
		t.Fatalf("client: %q", out)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if c.len() != 1 {
		t.Fatalf("%d events", c.len())
	}
	if uid, known := Peer(c.evs[0]); !known || uid != "1000" {
		t.Fatalf("post by uid 1000 marked %q known=%v", uid, known)
	}
}
