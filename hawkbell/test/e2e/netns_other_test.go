//go:build e2e && !linux

package e2e

import (
	"errors"
	"net"
)

// Network namespaces are Linux only; the tests that use them skip elsewhere
// before they get here.

var errNoNetNS = errors.New("network namespaces are Linux only")

func nsLoopbackUp(pid string) error { return errNoNetNS }

func nsListen(pid string) (net.Listener, error) { return nil, errNoNetNS }

func nsDial(pid, addr string) error { return errNoNetNS }
