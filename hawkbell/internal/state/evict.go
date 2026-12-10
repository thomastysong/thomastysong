package state

import "strings"

// Eviction and the fail-closed policies.
//
// A policy of the form "no bad row exists" reads a capped table. If the cap
// dropped rows by age alone, anyone who can add rows could push a bad row
// out with harmless ones and turn the policy green: an account that floods
// findings, a home directory with thousands of MCP declarations, a burst of
// agent processes. Every table a shipped policy reads therefore evicts the
// rows that policy fails on last, and only then by age. A flood of rows the
// policy does fail on can still displace an older one, but then the policy
// keeps failing, which is the signal.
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
