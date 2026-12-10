package hookcmd

import (
	"io"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// ReasonNoArguments is the health reason of a hook payload that reached
// hawkbell started without any argument (RunWithoutArguments).
const ReasonNoArguments = "hook_started_without_arguments"

// RunWithoutArguments handles `hawkbell` started with no argument at all
// and standard input that is not a terminal. An agent release that does not
// know the exec form of a hook command (Claude Code before 2.1.139 ignores a
// hook's "args") starts the registered binary without "hook --agent ...".
// The command framework would print its usage on stderr and exit 2, and
// agents read exit 2 from a hook as a block: every hooked tool call would be
// refused.
//
// It reads stdin the way the hook does (bounded in size and time) and
// reports whether it held a hook payload: a JSON object whose
// hook_event_name (or Copilot's hookEventName) is an event some dialect
// registers. If it did, the caller exits 0 and prints nothing: this is an
// observe-mode hook that does not know its agent. Nothing is decided and
// the call itself is not recorded, because without --agent the payload's
// dialect could only be guessed; one health record (ReasonNoArguments) is
// appended within the usual bounded wait so that the broken registration
// shows. Any other input returns false and the caller keeps its usage and
// exit code.
func RunWithoutArguments(stdin io.Reader, env Env) (handled bool) {
	return runWithoutArguments(stdin, opts{}, env)
}

func runWithoutArguments(stdin io.Reader, o opts, env Env) (handled bool) {
	// A panic once the payload was recognised still returns true (the
	// agent must not see exit 2); before that nothing was claimed.
	defer func() { _ = recover() }()
	env = env.withDefaults()
	t0 := env.Now()
	cfgPath := configPath(o)
	cfg, _ := loadConfig(cfgPath)
	in := readBounded(stdin, inputCap(cfg), observeDeadline/2)
	if hookEventOf(in.b) == "" {
		return false
	}
	handled = true
	if killSwitch(cfgPath) {
		return true
	}
	m := modeOf(cfg)
	if !m.enabled {
		return true
	}
	s := &supervisor{o: o, env: env, cfg: cfg, m: m, t0: t0, payload: in.b}
	s.note(ReasonNoArguments, "hawkbell was started without arguments; the hook registration's arguments did not reach it")
	s.flush()
	return true
}

// hookEventOf returns the hook event a payload names when it is one that
// some dialect registers (case-insensitive, as agents differ in case), and
// "" for anything else. It reads only top-level string fields, so a
// truncated or hostile payload costs one linear scan.
func hookEventOf(b []byte) string {
	f := topLevelStrings(b, "hook_event_name", "hookEventName")
	for _, key := range []string{"hook_event_name", "hookEventName"} {
		name := f[key]
		if name == "" || len(name) > 64 {
			continue
		}
		for _, d := range hookio.All() {
			for _, he := range append(d.Events(), hookio.NewerEvents(d.ID())...) {
				if strings.EqualFold(he.Name, name) {
					return he.Name
				}
			}
		}
	}
	return ""
}
