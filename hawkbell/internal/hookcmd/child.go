package hookcmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// postReplyWait is how long a hook goes on once its answer is final. It is
// one budget for everything that comes after the answer: the worker's
// deferred state save, its own appends (it writes a second marker,
// recordsEnd, once they are all written) and pruning (counted from its end
// marker), then the supervisor's
// health records and the worker it starts to record a call whose first
// worker died (a health record still being written without the spool's
// lock gets lateHealthWait more: it is the only count of a lost call).
// Before it existed a worker that had answered kept the rest
// of the deadline, so a spool lock held by another process cost the agent
// the whole deadline on every call, with the answer long written.
const postReplyWait = 250 * time.Millisecond

// childResult is what became of one worker process.
type childResult struct {
	stdout   []byte // at most capOut+1 bytes
	complete bool   // stdout was read to EOF
	exited   bool   // the process exited on its own (not killed by us)
	code     int    // exit code when exited normally; -1 otherwise
	state    string // fixed-format description for health records
	timedOut bool
	// finalAt is when the end marker of a framed reply was read; zero
	// when none was. afterReply: the worker was killed because it was
	// still running grace after that, not because the deadline passed.
	finalAt    time.Time
	afterReply bool
	startErr   error
}

// selfExe is the binary the supervisor re-executes. On Linux
// /proc/self/exe names the running image even after a package upgrade
// replaced or removed the file, so the worker is always the same build as
// its supervisor. Nothing found on disk or in the payload is ever executed.
func selfExe(env Env) (string, error) {
	if env.Exe != "" {
		return env.Exe, nil
	}
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/self/exe"); err == nil {
			return "/proc/self/exe", nil
		}
	}
	return os.Executable()
}

// runChild starts the worker with the payload on stdin, its stdout on a
// pipe and its stderr on the null device, and waits until deadline. env is
// the worker's environment (workerEnv); nil inherits this process's. It
// uses os.StartProcess directly: the only program ever started is this
// binary, so there is nothing for os/exec's path lookup to do.
//
// With grace > 0 the deadline is for the answer only. Once the reply's end
// marker has been read the decision is final, and the worker gets grace
// from that moment to append its records and exit, whether the deadline is
// further away (it no longer keeps the rest of it) or nearer (an answer
// given just inside a short guard deadline still gets its record written).
// It is killed only after the marker, never before on that account. With
// grace 0 the worker is killed at the deadline whatever it has written.
func runChild(exe string, argv, env []string, payload []byte, capOut int, deadline time.Time, grace time.Duration) (res childResult) {
	res.code = -1
	inR, inW, err := os.Pipe()
	if err != nil {
		res.startErr = err
		return res
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		res.startErr = err
		return res
	}
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		res.startErr = err
		return res
	}
	p, err := os.StartProcess(exe, argv, &os.ProcAttr{Env: env, Files: []*os.File{inR, outW, null}, Sys: sysProcAttr()})
	// The child holds its own copies; ours must close so EOF and EPIPE
	// reach the right side.
	inR.Close()
	outW.Close()
	null.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		res.startErr = err
		return res
	}

	go func() {
		defer func() { _ = recover() }()
		_, _ = inW.Write(payload) // EPIPE when the worker died early: nothing to do
		inW.Close()
	}()

	type readDone struct {
		b        []byte
		complete bool
		finalAt  time.Time
	}
	readCh := make(chan readDone, 1)
	// finalCh is closed when the output read so far ends with the reply's
	// end marker. Without a grace nothing waits on it.
	var finalCh chan struct{}
	if grace > 0 {
		finalCh = make(chan struct{})
	}
	go func() {
		var d readDone
		defer func() {
			_ = recover()
			readCh <- d
		}()
		buf := make([]byte, 0, 4096)
		chunk := make([]byte, 4096)
		for {
			n, err := outR.Read(chunk)
			if n > 0 && len(buf) <= capOut {
				buf = append(buf, chunk[:min(n, capOut+1-len(buf))]...)
			}
			// The end of the records can arrive in the same read.
			if n > 0 && d.finalAt.IsZero() && (bytes.HasSuffix(buf, []byte(replyEnd)) || bytes.HasSuffix(buf, []byte(replyEnd+recordsEnd))) {
				d.finalAt = time.Now()
				if finalCh != nil {
					close(finalCh)
				}
			}
			if err != nil {
				d.b, d.complete = buf, errors.Is(err, io.EOF)
				return
			}
		}
	}()

	waitCh := make(chan *os.ProcessState, 1)
	go func() {
		defer func() { _ = recover() }()
		st, _ := p.Wait()
		waitCh <- st
	}()

	timer := time.NewTimer(max0(time.Until(deadline)))
	defer timer.Stop()
	var st *os.ProcessState
	kill := func() {
		res.timedOut = true
		_ = p.Kill()
		// A process in uninterruptible sleep may not die at once; the
		// agent is not kept waiting for it.
		select {
		case st = <-waitCh:
		case <-time.After(250 * time.Millisecond):
		}
	}
	// answered: the worker's final reply has been read.
	answered := func() bool {
		select {
		case <-finalCh:
			return true
		default:
			return false
		}
	}
	finish := func() {
		after := time.NewTimer(grace)
		defer after.Stop()
		select {
		case st = <-waitCh:
			res.exited = true
		case <-after.C:
			res.afterReply = true
			kill()
		}
	}
	select {
	case st = <-waitCh:
		res.exited = true
	case <-finalCh:
		finish()
	case <-timer.C:
		// The deadline and the answer can arrive together.
		if answered() {
			finish()
		} else {
			kill()
		}
	}
	if st != nil {
		res.state = st.String()
		if res.exited {
			res.code = st.ExitCode()
		}
	} else {
		res.state = "not reaped"
	}

	// The worker's exit closes its end of the pipe, so EOF follows at once
	// unless something inherited the descriptor; do not wait long for that.
	select {
	case d := <-readCh:
		res.stdout, res.complete, res.finalAt = d.b, d.complete, d.finalAt
	case <-time.After(100 * time.Millisecond):
		outR.Close()
		res.stdout, res.complete = nil, false
	}
	return res
}

// workerArgs is the worker's command line. The supervisor passes its own
// parent pid (the agent, or the shell the agent started) so the worker
// records the right caller, plus its start time and hard deadline, asks
// for a framed reply, and says what it knows about stdin that the payload
// itself cannot: that the agent had not closed it in time, and the size of
// what was drained past the cap. The digest of those bytes goes through
// the environment instead (workerEnv): see envStdinSHA256.
func workerArgs(o opts, cfgPath string, ppid int, t0, deadline time.Time, in inputResult) []string {
	a := []string{"hawkbell", "hook", "--worker", "--framed", "--config", cfgPath,
		"--ppid", strconv.Itoa(ppid),
		"--t0", strconv.FormatInt(t0.UnixNano(), 10),
		"--deadline", strconv.FormatInt(deadline.UnixNano(), 10)}
	if in.timedOut {
		a = append(a, "--stdin-cut")
	}
	if overCap(in) {
		a = append(a, "--stdin-bytes", strconv.FormatInt(in.total, 10))
	}
	if o.agent != "" {
		a = append(a, "--agent", o.agent)
	}
	if o.event != "" {
		a = append(a, "--event", o.event)
	}
	return a
}

// envStdinSHA256 carries the SHA-256 of an over-cap payload from the
// supervisor to its worker, which reports it on the payload-anomaly record
// (where package privacy keys it before anything ships).
//
// It used to be the worker's --stdin-sha256 argument. A process's argument
// vector is readable by every local user (/proc/<pid>/cmdline is
// world-readable on Linux unless /proc is mounted with hidepid, and ps shows
// it), and an unkeyed digest of the agent's payload is a guessing oracle for
// what the agent was doing. The environment is not: /proc/<pid>/environ is
// readable only by the process's owner and root (ptrace access rules), and
// the owner is the user who sent the payload. UNVERIFIED: the same holds on
// macOS (KERN_PROCARGS2) and Windows (the PEB needs PROCESS_VM_READ); on
// both the argument vector was the weaker of the two in any case.
const envStdinSHA256 = "HAWKBELL_HOOK_STDIN_SHA256"

// overCap reports whether the supervisor read more than it passes on, so
// the worker cannot see the payload's size and digest for itself.
func overCap(in inputResult) bool { return in.sum != "" && in.total > int64(len(in.b)) }

// workerEnv is the worker's environment: base (this process's, normally
// os.Environ()) without any inherited envStdinSHA256, so an agent cannot
// plant a digest, plus the supervisor's own when the payload was over the
// cap. Names are compared case-insensitively because Windows does.
func workerEnv(base []string, in inputResult) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, envStdinSHA256) {
			continue
		}
		out = append(out, kv)
	}
	if overCap(in) {
		out = append(out, envStdinSHA256+"="+in.sum)
	}
	return out
}

// workerEnviron is workerEnv over this process's environment.
func workerEnviron(in inputResult) []string { return workerEnv(os.Environ(), in) }

// handoffDigest is the worker's side of envStdinSHA256: the digest its
// supervisor passed, or "" (adoptSupervisorRead validates it).
func handoffDigest(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	return getenv(envStdinSHA256)
}
