package otelrecv

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Who posted a record.
//
// Any local account can post to the loopback port, and a record names its
// session and agent itself, so what a record says proves nothing about the
// account it is about. Where the operating system can say which account
// holds the client end of the connection (Linux: one sock_diag lookup per
// request, see peer_linux.go), every record of the request carries that
// account's uid; the engine compares it with the account of the session the
// record names. Elsewhere, or when the lookup fails (the client closed its
// end, the receiver runs in another network namespace than the client), the
// record carries nothing and its sender is unknown.
//
// The uid travels in Event.Feat, which is never serialized: no spool file,
// replayed record or OTLP attribute can set it, only a Receiver in the same
// process as the engine. The key starts with "features." so that it stays
// out of the field view rules match on and out of every evidence map.
const peerKey = "features.otel_peer_uid"

// Peer reports the user id (decimal) of the account whose process posted ev
// to a Receiver of this process, when the receiver could establish it.
func Peer(ev *event.Event) (uid string, known bool) {
	if ev == nil || ev.Feat == nil {
		return "", false
	}
	uid, known = ev.Feat[peerKey].(string)
	return uid, known && uid != ""
}

// SetPeer marks ev as posted by the account uid. The receiver calls it for
// every record of a request whose sender it established; tests call it to
// stand in for the receiver.
func SetPeer(ev *event.Event, uid string) {
	if ev == nil || uid == "" {
		return
	}
	if ev.Feat == nil {
		ev.Feat = map[string]any{}
	}
	ev.Feat[peerKey] = uid
}

// requestPeer is the account of the client end of req's connection, looked
// up while the client waits for the answer (its end is still open).
func (r *Receiver) requestPeer(req *http.Request) (string, bool) {
	la, _ := req.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if la == nil {
		// Not served from a TCP listener (a test calling the handler).
		return "", false
	}
	remote, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return "", false
	}
	lookup := r.peerOf
	if lookup == nil {
		lookup = peerUID
	}
	uid, ok := lookup(la.AddrPort(), remote)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(uint64(uid), 10), true
}
