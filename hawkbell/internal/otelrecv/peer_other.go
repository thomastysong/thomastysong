//go:build !linux

package otelrecv

import "net/netip"

// peerUID is not implemented outside Linux: the receiver does not look up
// the account behind a connection there, so every sender is unknown and
// what its records report counts as unauthenticated (peer.go).
func peerUID(local, remote netip.AddrPort) (uint32, bool) {
	return 0, false
}
