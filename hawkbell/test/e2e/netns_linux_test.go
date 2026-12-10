//go:build e2e && linux

package e2e

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// The private namespaces of the real-agent and daemon tests have a network
// namespace of their own, with only a loopback interface: an agent started
// there reaches nothing but the stand-ins the test serves inside it. The
// host may have no iproute2 to bring that loopback up, and the stand-ins
// are served by the test process, so both are done here: a thread of the
// test joins the namespace, does the one thing, and goes back.

// inNetNS runs fn on an operating-system thread that has joined the network
// namespace of process pid. A socket fn creates belongs to that namespace
// for its whole life, whichever thread uses it later. The work runs on a
// goroutine of its own: if the thread cannot return to the test's own
// namespace, the goroutine ends with the thread locked and Go discards the
// thread instead of reusing it.
func inNetNS(pid string, fn func() error) error {
	target, err := os.Open("/proc/" + pid + "/ns/net")
	if err != nil {
		return err
	}
	defer target.Close()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		self, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer self.Close()
		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- fmt.Errorf("setns: %w", err)
			return
		}
		ferr := fn()
		if err := unix.Setns(int(self.Fd()), unix.CLONE_NEWNET); err != nil {
			// Still locked: the thread dies with this goroutine.
			done <- fmt.Errorf("setns back: %w", err)
			return
		}
		runtime.UnlockOSThread()
		done <- ferr
	}()
	return <-done
}

// nsLoopbackUp sets the loopback interface of pid's network namespace up.
func nsLoopbackUp(pid string) error {
	return inNetNS(pid, func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		ifr, err := unix.NewIfreq("lo")
		if err != nil {
			return err
		}
		if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
			return fmt.Errorf("SIOCGIFFLAGS: %w", err)
		}
		ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
			return fmt.Errorf("SIOCSIFFLAGS: %w", err)
		}
		return nil
	})
}

// nsListen opens a TCP listener on the loopback address of pid's network
// namespace.
func nsListen(pid string) (net.Listener, error) {
	var ln net.Listener
	err := inNetNS(pid, func() error {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		return err
	})
	return ln, err
}

// nsDial connects to addr from pid's network namespace and closes the
// connection without sending anything: a check that something listens.
func nsDial(pid, addr string) error {
	return inNetNS(pid, func() error {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
		}
		return err
	})
}
