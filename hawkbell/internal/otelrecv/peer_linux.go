//go:build linux

package otelrecv

import (
	"encoding/binary"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// Sizes and values of the sock_diag interface (linux/sock_diag.h,
// linux/inet_diag.h). The structures are the same on every architecture:
// fixed-width members, no padding between them.
const (
	sockDiagByFamily = 20 // SOCK_DIAG_BY_FAMILY
	nlHdrLen         = 16 // struct nlmsghdr
	diagReqLen       = 56 // struct inet_diag_req_v2
	diagMsgLen       = 72 // struct inet_diag_msg
	diagSockIDLen    = 48 // struct inet_diag_sockid
	diagAddrsLen     = 36 // ports and addresses at the start of the sockid

	tcpStateClose  = 7  // TCP_CLOSE
	tcpStateListen = 10 // TCP_LISTEN

	peerLookupWait  = 200 * time.Millisecond
	peerLookupReads = 4 // datagrams read before giving up
)

// peerUID asks the kernel which account owns the TCP socket whose local end
// is remote and whose peer is local, that is the client end of a connection
// this process accepted. It is one exact lookup in the socket table of this
// process's network namespace (NETLINK_SOCK_DIAG, no dump): its cost does
// not depend on how many sockets the host has, and it needs no privilege.
// A client in another network namespace is not found.
func peerUID(local, remote netip.AddrPort) (uint32, bool) {
	la, ra := local.Addr().Unmap(), remote.Addr().Unmap()
	if !la.IsValid() || !ra.IsValid() || la.Is4() != ra.Is4() {
		return 0, false
	}
	family := uint8(unix.AF_INET6)
	if ra.Is4() {
		family = unix.AF_INET
	}
	var want [diagSockIDLen]byte
	putSockID(want[:], ra, remote.Port(), la, local.Port())

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, false
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(peerLookupWait.Nanoseconds())
	if unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv) != nil {
		return 0, false
	}

	var req [nlHdrLen + diagReqLen]byte
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], sockDiagByFamily)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:], 1) // sequence number
	d := req[nlHdrLen:]
	d[0] = family
	d[1] = unix.IPPROTO_TCP
	copy(d[8:8+diagSockIDLen], want[:])
	if unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return 0, false
	}

	var buf [1024]byte
	for range peerLookupReads {
		n, from, err := unix.Recvfrom(fd, buf[:], 0)
		if err != nil {
			return 0, false
		}
		// Only the kernel (netlink port 0) may answer.
		if nl, isNL := from.(*unix.SockaddrNetlink); !isNL || nl.Pid != 0 {
			continue
		}
		return diagAnswer(buf[:n], family, want[:diagAddrsLen])
	}
	return 0, false
}

// diagAnswer reads the kernel's answer to one exact lookup: a single
// inet_diag_msg, or an error message when no socket has those ends. ok is
// false whenever the answer could be about anything else than a connected
// socket with exactly the ends asked about that a process still holds:
//
//   - the kernel answers with a listening socket when no connection matches
//     but something listens on the client's old port, so the ends and the
//     state of the answer are compared with the question;
//   - a socket its process has closed has no owner any more (the kernel
//     reports uid 0 and inode 0 for it), and uid 0 must not be read as root.
func diagAnswer(msg []byte, family uint8, addrs []byte) (uint32, bool) {
	if len(msg) < nlHdrLen+diagMsgLen || len(addrs) != diagAddrsLen {
		return 0, false
	}
	if l := binary.NativeEndian.Uint32(msg[0:]); l < nlHdrLen+diagMsgLen || int64(l) > int64(len(msg)) {
		return 0, false
	}
	if binary.NativeEndian.Uint16(msg[4:]) != sockDiagByFamily {
		return 0, false // NLMSG_ERROR: no such socket
	}
	m := msg[nlHdrLen : nlHdrLen+diagMsgLen]
	// Ports and addresses must be the connection's own; interface and
	// cookie are the kernel's to fill.
	if m[0] != family || string(m[4:4+diagAddrsLen]) != string(addrs) {
		return 0, false
	}
	if state := m[1]; state == tcpStateListen || state == tcpStateClose {
		return 0, false
	}
	uid := binary.NativeEndian.Uint32(m[64:])
	inode := binary.NativeEndian.Uint32(m[68:])
	if inode == 0 {
		return 0, false
	}
	return uid, true
}

// putSockID fills a struct inet_diag_sockid: source is the socket's own
// end, destination its peer; ports and addresses are in network byte order.
func putSockID(id []byte, src netip.Addr, sport uint16, dst netip.Addr, dport uint16) {
	binary.BigEndian.PutUint16(id[0:], sport)
	binary.BigEndian.PutUint16(id[2:], dport)
	copy(id[4:20], src.AsSlice())
	copy(id[20:36], dst.AsSlice())
	// No interface; the cookie INET_DIAG_NOCOOKIE matches any socket.
	for i := 40; i < 48; i++ {
		id[i] = 0xff
	}
}
