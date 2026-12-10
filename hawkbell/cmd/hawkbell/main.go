// Command hawkbell is the AI-agent detection sensor: one binary that is the
// daemon (`hawkbell run`), the hook every agent calls (`hawkbell hook`), the
// osquery extension (started by osquery as hawkbell.ext), and the operator's
// tool for scans, rules, hooks, bundles, exports and diagnostics.
//
// Two entry points bypass the command framework entirely, because the
// program that starts them reads hawkbell's output as a protocol:
//
//   - `hawkbell hook ...` is called by an AI agent on every tool call. Its stdout
//     is the agent's control channel and its stderr is shown to the user or
//     the model, so nothing may be printed before internal/hookcmd takes
//     over, and nothing else is initialised on its way there.
//   - osquery starts extensions with --socket, --timeout and --interval and
//     no command word; the binary also recognises the extension name it is
//     installed under (hawkbell.ext, hawkbell.ext.exe).
//
// A third, `hawkbell` with no argument and a hook payload on stdin, is an
// agent that lost the arguments of its hook registration (bareHookCall).
package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
)

func main() {
	args := os.Args[1:]
	if isHookCall(args) {
		// The hot path: one process per agent event. hookcmd.Run exits 0 on
		// every outcome and never writes to stderr.
		hookcmd.Version = versionString()
		os.Exit(hookcmd.Run(os.Stdin, os.Stdout, os.Stderr, args[1:], hookcmd.OSEnv()))
	}
	if isExtension(os.Args) {
		os.Exit(runExtension(args, os.Stderr))
	}
	if bareHookCall(args, os.Stdin, hookcmd.OSEnv()) {
		os.Exit(0)
	}
	os.Exit(newApp().main(args))
}

// bareHookCall handles hawkbell started with no argument at all by an agent
// that dropped the arguments of its hook registration (Claude Code before
// 2.1.139 ignores a hook's "args"). Without it the usage below goes to
// stderr with exit 2, which agents read as "block this action". It reports
// true when stdin held a hook payload; the process then exits 0 with nothing
// written. A terminal (or /dev/null) on stdin is a person: they get the
// usage as before without anything being read, and so does any input that
// is not a hook payload.
func bareHookCall(args []string, stdin *os.File, env hookcmd.Env) bool {
	if len(args) != 0 || stdin == nil {
		return false
	}
	if fi, err := stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice != 0 {
		return false
	}
	hookcmd.Version = versionString()
	return hookcmd.RunWithoutArguments(stdin, env)
}

// isHookCall reports whether args are an agent's hook call. `hawkbell hook
// --help` (or -h) alone is a person asking for the usage: it goes to the
// command framework, which prints it, instead of to the hook, which would
// read stdin and record an empty event. Agents always pass --agent.
func isHookCall(args []string) bool {
	if len(args) == 0 || args[0] != "hook" {
		return false
	}
	return len(args) != 2 || (args[1] != "--help" && args[1] != "-h")
}

// isExtension reports whether osquery started this process as an
// extension: either the executable carries the extension name, or the
// arguments are osquery's (they start with a flag and include --socket).
// A command word first ("hawkbell doctor --socket") is never an extension
// call, so a typo cannot turn an operator command into a socket client.
func isExtension(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	name := strings.ToLower(filepath.Base(argv[0]))
	if strings.HasSuffix(name, ".ext") || strings.HasSuffix(name, ".ext.exe") {
		return true
	}
	args := argv[1:]
	if len(args) == 0 || !strings.HasPrefix(args[0], "-") {
		return false
	}
	for _, a := range args {
		if a == "--socket" || a == "-socket" || strings.HasPrefix(a, "--socket=") || strings.HasPrefix(a, "-socket=") {
			return true
		}
	}
	return false
}
