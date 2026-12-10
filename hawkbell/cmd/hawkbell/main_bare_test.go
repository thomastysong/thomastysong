package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// stdinFrom returns a pipe whose other end has written body and closed.
func stdinFrom(t *testing.T, body string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	go func() {
		_, _ = w.WriteString(body)
		w.Close()
	}()
	return r
}

// `hawkbell` with no argument, started by an agent that dropped the hook's
// arguments, is a quiet exit 0 when stdin holds a hook payload. A person
// at a terminal, a command word, and any other input keep the usage and
// exit 2.
func TestBareHookCall(t *testing.T) {
	t.Setenv(spool.EnvSpool, filepath.Join(t.TempDir(), "spool"))
	const payload = `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`

	start := time.Now()
	if !bareHookCall(nil, stdinFrom(t, payload), hookcmd.OSEnv()) {
		t.Fatal("a hook payload on a pipe was not handled")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("took %v", took)
	}

	if bareHookCall(nil, stdinFrom(t, "not a hook\n"), hookcmd.OSEnv()) {
		t.Fatal("other input was handled")
	}
	if bareHookCall([]string{"scan"}, stdinFrom(t, payload), hookcmd.OSEnv()) {
		t.Fatal("a command word was handled")
	}
	if bareHookCall(nil, nil, hookcmd.OSEnv()) {
		t.Fatal("no stdin was handled")
	}
	// /dev/null is a character device, like a terminal: nothing is read.
	if f, err := os.Open(os.DevNull); err == nil {
		defer f.Close()
		if bareHookCall(nil, f, hookcmd.OSEnv()) {
			t.Fatal("a character device was handled")
		}
	}
	// A regular file with a payload is not a terminal: handled.
	p := filepath.Join(t.TempDir(), "payload.json")
	writeTestFile(t, p, payload, 0o600)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !bareHookCall(nil, f, hookcmd.OSEnv()) {
		t.Fatal("a payload in a file was not handled")
	}

	// The framework itself is unchanged: no argument is a usage error.
	ta := newTestApp(t)
	if code := ta.run(); code != exitUsage || ta.errb.Len() == 0 {
		t.Fatalf("hawkbell with no argument: exit %d, stderr %q", code, ta.errb.String())
	}
}
