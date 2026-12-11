package hookinstall

import (
	"sort"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// notes collects the facts an operator must know about one plan.
type notes struct{ list []string }

func (n *notes) add(s string) {
	for _, have := range n.list {
		if have == s {
			return
		}
	}
	n.list = append(n.list, s)
}

func (n *notes) first(s string) { n.list = append([]string{s}, n.list...) }

func (n *notes) String() string { return strings.Join(n.list, "; ") }

// coexistProblem refuses to put a second sensor's handler next to another
// one unless asked to: two handlers double the latency on every tool call
// and, in guard mode, give two answers to the same question.
func coexistProblem(t target, o Options, cur fileState, rel related, n *notes, noWrite bool) string {
	found := map[string]string{}
	for _, s := range rel.sensorList() {
		found[s] = rel.sensors[s]
	}
	if cur.exists {
		var sensors []string
		if t.kind == kindTOML {
			if td, err := parseTOML(cur.data); err == nil {
				_, _, sensors = td.counts()
			}
		} else if d, err := parseJSON(cur.data); err == nil {
			_, sensors = scanHooks(d, t.kind).foreign()
		}
		for _, s := range sensors {
			found[s] = t.path
		}
	}
	if len(found) == 0 {
		return ""
	}
	var parts []string
	for _, s := range sortedKeys(found) {
		parts = append(parts, s+" ("+found[s]+")")
	}
	if !o.Coexist && !noWrite {
		return "another sensor's hook is already registered for this agent: " + strings.Join(parts, ", ") + "; nothing written (set Coexist to install next to it)"
	}
	n.add("also registered: " + strings.Join(parts, ", ") + "; both handlers run on every event")
	return ""
}

// installNotes states the side effects and limits of the hook tier.
// selfOff is the switch for every hook in the file as the plan leaves it
// (see hooksOffIn): install keeps a disableAllHooks it finds there, as it
// keeps any key it does not own.
func installNotes(t target, o Options, rel related, selfOff *bool, n *notes) {
	for _, u := range rel.unread {
		n.add("not checked for other sensors, policy or telemetry: " + u)
	}
	if o.FailClosed {
		switch {
		case !o.Guard:
			n.add("FailClosed takes effect only with Guard; hooks fail open")
		case !dialects[t.dialect].failClosed:
			n.add("this agent cannot make a failing hook block the action; hooks fail open")
		}
	}
	if o.OTel != "" && t.dialect != "claude" && t.dialect != "gemini" && t.dialect != "codex" {
		n.add("native OpenTelemetry export is not configured for this agent")
	}
	managed := t.scope != event.ScopeUser
	switch t.dialect {
	case "claude":
		if managed {
			// code.claude.com/docs/en/managed-settings.md, "When an admin
			// document counts as present" and "Let an embedding host add
			// policy".
			n.add(`Claude Code treats this drop-in as an admin policy source: while it exists, the user-writable HKCU policy and settings passed by an embedding host are ignored unless parentSettingsBehavior is "merge"`)
			if sh := shadowOf(t, o, rel, selfOff); sh.shadowed {
				n.add("installed but shadowed: " + sh.why)
			} else {
				n.add(`not visible from disk: server-managed settings outrank this file under the default managedSourcesBehavior "first-wins"`)
			}
		} else if rel.managedOnly != "" {
			n.add("allowManagedHooksOnly in " + rel.managedOnly + " makes Claude Code ignore user hooks; install in the managed scope")
		} else if sh := shadowOf(t, o, rel, selfOff); sh.shadowed {
			// disableAllHooks in the managed files or the user's own.
			n.add("installed but shadowed: " + sh.why)
		}
	case "codex":
		// codex-rs/core/src/session/mod.rs build_hooks_config and
		// codex-rs/hooks/src/engine/command_runner.rs: pwsh/powershell -NoProfile
		// -Command normally, %COMSPEC% /C without a single local
		// environment.
		if o.GOOS == "windows" {
			if plainWindowsPath(o.Binary) {
				n.add("commandWindows is written bare so that cmd.exe, Codex's fallback shell, can run it too; it has no missing-binary check (a missing binary shows a hook error on every event, which does not block)")
			} else {
				n.add("commandWindows is written for PowerShell, Codex's usual shell; cmd.exe, which Codex uses when a session has no single local environment, cannot run it")
			}
		}
		switch t.scope {
		case event.ScopeManaged:
			if o.GOOS == "darwin" {
				n.add("a cloud requirements source (not visible from disk) or the MDM profile com.openai.codex that defines hooks replaces these")
				if hits, _ := mdmProfiles(o, codexMDMDomain); len(hits) > 0 {
					n.add("an MDM profile for com.openai.codex is installed (" + hits[0] + "); its content was not parsed")
				}
			} else {
				n.add("a cloud requirements source that defines hooks replaces these (not visible from disk)")
			}
		case event.ScopeSystem:
			n.add("Codex loads hooks.json beside the system config.toml as a managed layer, without asking the user to trust it")
		default:
			// codex-rs/hooks/src/engine/discovery.rs: hook_trust_status.
			n.add("Codex runs user hooks only after the user trusts them in /hooks (or with --dangerously-bypass-hook-trust, which skips that review for every hooks file, a repository's included; the hawkbell daemon reports such a run as HB-COV-004)")
			if rel.managedOnly != "" {
				n.add("allow_managed_hooks_only in " + rel.managedOnly + " makes Codex ignore user hooks; install in the managed scope")
			}
		}
	case "copilot":
		// github/docs hooks-reference.md, "Exit codes for command hooks".
		n.add("a preToolUse hook that crashes or exits non-zero denies the tool call (only timeouts fail open); the command checks for the hawkbell binary first and exits 0 when it is missing")
		if managed {
			n.add("Copilot CLI loads policy files only while they are root-owned and not group- or world-writable")
		}
	case "gemini":
		if rel.disabledBy != "" {
			n.add("installed but switched off: hooksConfig.disabled in " + rel.disabledBy + " lists " + sensorName + ", so Gemini CLI does not run the hook until the entry is removed there")
		}
		if managed {
			n.add("install sets hooksConfig.enabled to true in this file where it is not set, so a user or project settings file that sets it to false no longer turns the hooks off; a hook listed in hooksConfig.disabled of any settings file still does not run (the lists merge and no file can take an entry back)")
			n.add(geminiTrustNote)
			n.add("GEMINI_CLI_SYSTEM_SETTINGS_PATH can point Gemini CLI at another system file: this tier is advisory")
		} else {
			n.add("hooksConfig.enabled=false in the system, user or project settings turns hooks off, and a hook listed in hooksConfig.disabled of any of them does not run")
			n.add(geminiTrustNote)
		}
	case "cursor":
		n.add("UNVERIFIED: the hooks.json fields timeout and failClosed could not be checked against Cursor documentation")
	}
}

// geminiTrustNote: Gemini CLI registers the hooks of every settings file,
// system and user included, as project hooks and drops them all when the
// folder is not trusted; only hooks that an installed extension brings are
// registered outside that check. Folder trust is on by default
// (security.folderTrust.enabled) and the user's answers are kept in
// trustedFolders.json. A session in an untrusted folder still runs tools
// once the user approves them, with no hook called.
// VERIFIED against @google/gemini-cli 0.71.1 (hookRegistry
// processHooksFromConfig, read 2026-11-28) and by running it with a folder
// marked DO_NOT_TRUST: no hook process is started.
const geminiTrustNote = "Gemini CLI runs no settings hook, this one included, in a folder the user marked untrusted (trustedFolders.json): such a session reaches hawkbell through its transcript only, and guard mode cannot answer for it"

// permNotes tells the operator about files beside a managed hook file that
// a non-admin could change. Install takes them back, but their content was
// written by somebody who was not meant to set policy for every user.
func permNotes(ps []permProblem, n *notes) {
	for _, p := range ps {
		switch {
		case !p.sibling:
		case p.fixable:
			n.add(p.String() + ": the agent loads it for every user; install makes it admin-only, review its content")
		default:
			n.add(p.String() + ": the agent loads it for every user and hawkbell cannot secure it; remove it")
		}
	}
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
