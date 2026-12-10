package state

import "strings"

// Eviction and the fail-closed policies.
//
// A policy of the form "no bad row exists" reads a capped table. If the cap
// dropped rows by age alone, anyone who can add rows could push a bad row
// out with harmless ones and turn the policy green: an account that floods
// findings, a home directory with thousands of MCP declarations, a burst of
// agent processes. Every table a shipped policy reads therefore evicts the
// rows that policy fails on last, and only then by age.
//
// A policy that looks back over a window (no high finding, no bypass
// session in PolicyLookback) protects its rows only while they are inside
// that window: an account can date the records of its own spool in the
// past, and rows no policy can see any more would otherwise fill the table
// and push every newer finding out while the policy stays green. And since
// any account can add findings, the detections table keeps each account's
// newest share ahead of the others: a flood of forged findings, even of
// ones the policy fails on, displaces the flooder's own rows first. Only
// accounts that each fill their share together can still displace an
// older violation, and then the policy keeps failing on theirs.
//
// For four tables the policy matches names from other packages' vocabulary
// (catalog switches and setting flags, MCP risk flags, project control-file
// flags). The lists below repeat exactly the names the shipped Fleet
// policies fail on; a test in internal/fleetgen fails when the two differ.
// A policy an operator writes over other columns or flags gets no such
// protection.
var (
	// bypassProcessFlags: agent_processes.flags values of the bypass policy.
	bypassProcessFlags = []string{
		"--dangerously-skip-permissions",
		"--permission-mode bypassPermissions",
		"--dangerously-bypass-approvals-and-sandbox",
		"--yolo",
		"--ask-for-approval never",
		"--allow-all",
		"--allow-all-tools",
		"--approval-mode yolo",
		"--force",
		"--yes-always",
		"--yes",
		"--auto_run",
		"-y",
	}
	// bypassSettingFlags: agents.risk_flags values of the bypass policy.
	bypassSettingFlags = []string{
		"bypass_permissions_default",
		"approvals_disabled",
		"allow_all_tools_env",
		"auto_approve_all_tools",
	}
	// riskyMCPFlags: mcp_servers.risk_flags values of the MCP policy.
	riskyMCPFlags = []string{"unpinned_package", "inline_secret", "token_in_url"}
	// hookAgents: agents.catalog_id values the hooks policy covers (the
	// catalog products with a hook dialect hawkbell speaks); it fails on
	// any of them whose hooks are not 'managed', '' included.
	hookAgents = []string{"claude-code", "codex", "copilot-cli", "cursor", "cursor-agent", "gemini-cli"}
	// autorunFlags: extensions.risk_flags values of the planted auto-run
	// file policy, which looks at project control files only.
	autorunFlags = []string{
		"autorun_hook",
		"autorun_rule",
		"autorun_task",
		"git_exec_key",
		"ide_exec_path_in_workspace",
	}
)

// PolicyFlags returns, by table name, the list-column values that keep a
// row from being evicted before rows without them (see above).
func PolicyFlags() map[string][]string {
	return map[string][]string{
		"agent_processes": append([]string(nil), bypassProcessFlags...),
		"agents":          append([]string(nil), bypassSettingFlags...),
		"mcp_servers":     append([]string(nil), riskyMCPFlags...),
		"extensions":      append([]string(nil), autorunFlags...),
	}
}

// HookAgents returns the catalog ids whose rows with hooks other than
// 'managed' are evicted last from the agents table (see above).
func HookAgents() []string { return append([]string(nil), hookAgents...) }

// inList is a SQL predicate that is true when col equals one of vals.
func inList(col string, vals []string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = quoteLiteral(v)
	}
	return col + " IN (" + strings.Join(parts, ", ") + ")"
}

// listHasAny is a SQL predicate that is true when the comma-separated list
// column holds one of vals as a whole element. instr is exact and
// case-sensitive, unlike LIKE, in which "_" is a wildcard; joinList never
// puts spaces around the commas.
func listHasAny(col string, vals []string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = "instr(',' || " + col + " || ',', " + quoteLiteral(","+v+",") + ") > 0"
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// hasFlag is listHasAny for one row in memory.
func hasFlag(flags, vals []string) bool {
	for _, f := range flags {
		f = strings.TrimSpace(f) // as joinList stores it
		for _, v := range vals {
			if f == v {
				return true
			}
		}
	}
	return false
}
