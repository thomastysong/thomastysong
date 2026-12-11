package privacy

import (
	"fmt"
	"strings"
)

// What the daemon keeps about excluded sessions (internal/engine/excluded.go:
// ExcludedFile, ExcludedKeep); engine imports this package, so the values
// are repeated here and pinned by TestDescribeExcludedSessionsFile.
const (
	excludedFile     = "excluded-sessions"
	excludedKeepDays = 30
)

// Describe returns plain-language lines for `hawkbell privacy show`: what is
// collected, in which profile, and what never leaves the machine. The text
// is written for the person whose machine this is.
func (p *Policy) Describe() []string {
	s := p.settings()
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }

	add("Privacy profile: %s.", s.profile)
	add("Detection runs on this machine. The profile only decides what is written for shipping; nothing is uploaded by this program itself.")
	switch s.profile {
	case ProfileMinimal:
		add("Leaves this machine: detection findings, inventory of AI tools and their configuration, posture check results, sensor health, and per-session summaries (counts, tool kinds, hosts contacted, classes of sensitive paths touched).")
		add("Stays on this machine: agent activity (commands, file paths, URLs, prompts). It is kept in a local ring buffer. Exception: when a finding is raised, the few preceding steps of that session are shipped with it, with commands redacted and no prompt text, tool input or tool output.")
	case ProfileStandard:
		add("Leaves this machine: everything in the minimal profile, plus agent activity: tool calls with commands redacted structurally (credentials removed from flags, assignments, headers, URLs and piped input), file paths, hosts, and URLs without query strings.")
		add("Not shipped in this profile: prompt text, web search queries, tool input and tool output. Only the names of tool arguments, lengths rounded up to a power of four, and keyed digests are shipped.")
	case ProfileFull:
		add("Leaves this machine: everything in the standard profile, plus prompt text, web search queries, tool input (which includes the beginning of file contents an agent writes) and the beginning of tool output (at most %d bytes per field), all with credentials redacted.", s.maxField)
		add("Redaction of free text is pattern-based: \"password=hunter2\" is removed, \"my password is hunter2\" is not. Treat this profile as content collection.")
		add("Text an agent types into a program that is already running ships in this profile too, redacted as a command line. A typed line that is a single word, which is what an answer to a password prompt looks like, is withheld, unless it is a command detection looks for (a path to a script, or a program such as sudo).")
	}
	if s.profile == ProfileFull {
		add("Never leaves this machine in any profile: values of detected credentials (or any unkeyed fingerprint of them), the path of the agent's session transcript, and anything from excluded sessions.")
	} else {
		add("Never leaves this machine in this profile: values of detected credentials (or any unkeyed fingerprint of them), prompt text, tool output (except at most the first %d bytes of a failed tool's error message, redacted), the content of files the agent writes with its file tools, the path of the agent's session transcript, and anything from excluded sessions.", maxErrStd)
		when := "it ships with the command"
		if s.profile == ProfileMinimal {
			when = "when a command is shipped with a finding, that text goes with it"
		}
		add("Text a shell command writes into a file (a heredoc, echo or printf) is part of the command line: %s. Credentials are removed from it by pattern and by position, and all of it is removed when the target is a credential file (.netrc, .pgpass, .env, cloud, Docker, Kubernetes, Git and package-manager credentials, private keys).", when)
		add("A prompt handed to an agent on its command line (claude -p \"...\", codex exec \"...\", also when the agent is started through node, python -m or a package runner such as npx or uvx) is prompt text as well: in process.args it is replaced by a marker that keeps only its size. Not recognized as a prompt: a one-word prompt of an agent this program has no table for, an agent started from a script whose file name is not the agent's, and a prompt inside a shell command line (sh -c \"claude -p ...\"), which is redacted as a command line.")
		add("Text an agent types into a program that is already running is replaced by a marker that keeps only its size. The one exception is a finding whose rule names the command as evidence: it shows the typed text, redacted as a command line, with every line that is a single word withheld unless it is a command detection looks for.")
	}
	add("Paths under your home directory are shown as ~/... .")
	if s.key != nil {
		id := s.keyID
		if id == "" {
			id = "unnamed"
		}
		add("A tenant key is configured (key id %s). Content digests (of prompts, tool input and output of at least %d characters) and identifiers are HMAC-SHA-256 with that key, so the log store cannot look values up by hashing guesses.", id, DigestMinLen)
		add("Limit of the key: it is present on every machine of the organisation, so it protects against readers of the central log store and against linking across organisations, not against someone with administrator rights on a machine.")
	} else {
		add("No tenant key is configured: no digest of any content and no pseudonym is shipped, and credential markers carry no fingerprint.")
	}
	switch {
	case s.pseudo && s.key != nil:
		add("User names are replaced by keyed pseudonyms (u_ followed by 16 hex digits); only the holder of the tenant key can link a pseudonym to a person.")
	case s.pseudo:
		add("User pseudonyms are requested but no tenant key is configured, so user names are removed instead.")
	default:
		add("User names are shipped as they are.")
	}
	if p != nil {
		ex := p.Exclude
		if len(ex.Paths)+len(ex.Repos)+len(ex.Users) == 0 {
			add("Exclusions: none.")
		} else {
			add("Excluded sessions are dropped before any content is looked at; only a count is kept.")
			if len(ex.Paths) > 0 {
				add("Excluded working directories: %s. A session is excluded when it works in one of them or started in one.", strings.Join(quoteAll(ex.Paths), ", "))
			}
			if len(ex.Repos) > 0 {
				add("Excluded repositories: %s. A session's repository is recognized from the .git/config above the directory it works in or started in: the URLs of the remote named origin, or of every remote when none is named origin. Git is not run.", strings.Join(quoteAll(ex.Repos), ", "))
				add("Not recognized as an excluded repository: one whose top directory (the directory that holds .git) is not the account's, which git refuses as well; one whose .git directory or config file is not owned by the account the session runs as (on Windows a file owned by Administrators or SYSTEM counts as the account's); in the hook, a .git, or a directory a .git file names, that is a symbolic link the account did not make; a remote past the first 512 KiB or 20,000 lines of .git/config; a remote that exists only through a url.insteadOf rewrite, an include file or the global git configuration; a repository found only through GIT_DIR. For a session seen without its hook (from the agent's session log or from its processes) the root service has to read the repository itself, and it does not recognize one whose .git, config file, or directory a .git or commondir file names is itself a symbolic link, one reached through a symbolic link that leads below the repository's top directory (a link to that directory, or to one above it, is followed), one under a directory the service cannot see (with the packaged systemd unit: /tmp), one in another container or mount namespace, one on a file system that does not answer within two seconds, one whose config file the account changes faster than the service reads (8 MiB at once, then 1 MiB a second), on Windows one on another host (\\\\host\\share) or one whose .git or commondir file names a directory there (the service does not open such a path), or any repository when host_root is set.")
			}
			if len(ex.Paths)+len(ex.Repos) > 0 {
				add("A session excluded for where it works stays excluded when it changes directory, and no guard decision is made for it. So that this holds from one hook call to the next, a note is kept on this machine for each excluded session: a file in the account's spool whose name is a hash and whose content is a time; it is deleted after the spool retention time.")
				add("An exclusion is about where a session works. A session that works somewhere else and reads or writes a file inside an excluded directory or repository is not excluded.")
			}
			if len(ex.Users) > 0 {
				add("Excluded accounts: %s.", strings.Join(quoteAll(ex.Users), ", "))
			}
			add("The service (daemon mode) remembers the sessions it excluded across its restarts, for %d days after a session's last record, in <data_dir>/checkpoints/%s: a keyed digest and the hour each session was last seen, with no session id, path, repository or account in it. Removing that file while the service is stopped makes it forget every session it remembers.", excludedKeepDays, excludedFile)
			add("Withdrawing an exclusion: at its next start the service forgets the sessions it remembers only for exclusions that are no longer configured and monitors them again; a session another configured exclusion also matched stays excluded. Sessions remembered by an earlier version of this program, which did not note the exclusion that matched, stay until %d days after their last record, or until that file is removed.", excludedKeepDays)
			if len(ex.Paths)+len(ex.Repos) > 0 {
				// The hook reads its notes while any directory or repository
				// exclusion is configured, whichever exclusion wrote them
				// (hookcmd/exclude.go), and the service drops a noted
				// session's telemetry whatever exclusions are configured
				// (daemon/exclnotes.go, engine/exclnote.go).
				add("The hook's notes outlive a withdrawn exclusion: while any working-directory or repository exclusion is configured, the hook keeps excluding a session it has a note for and renews the note while the session runs. With none configured the hook ignores the notes, but the service (unless host_root is set) still drops the OpenTelemetry records of a session that has one. A note is deleted after the spool retention time once it is no longer renewed.")
			}
		}
	}
	add("Detection evidence is limited to a fixed list of non-content fields (redacted command, paths, hosts, classes, counts, names and ids)%s.", map[bool]string{true: "; in this profile prompt text and tool output may be evidence, redacted and capped", false: "; prompt text and tool output are never evidence in this profile"}[s.profile == ProfileFull])
	add("Each record is at most %d bytes as written; longer fields are cut and named in the record's \"truncated\" list.", s.maxLine)
	return out
}

func quoteAll(in []string) []string {
	out := make([]string, 0, len(in))
	for i, s := range in {
		if i >= 32 {
			out = append(out, fmt.Sprintf("and %d more", len(in)-i))
			break
		}
		out = append(out, fmt.Sprintf("%q", capBytes(cleanUTF8(s), 256)))
	}
	return out
}
