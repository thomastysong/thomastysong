package features

import "github.com/thomastysong/thomastysong/hawkbell/internal/shellx"

// ShellWorkBudget is the most work (shellx.WorkDone) the shell analysis of
// a command line may do when Compute analyses it (analyzeBounded): the
// whole line, or the head and tail of an oversized one, and the end of a
// truncated one analysed again. It is exported for the package's external
// tests, which hold an evaluation to it.
func ShellWorkBudget(cmd string) int64 {
	b := shellx.WorkBudget(len(cmd))
	if len(cmd) > maxScan {
		b = shellx.WorkBudget(len(cutHead(cmd, scanHead))) + shellx.WorkBudget(len(cutTail(cmd, scanTail)))
	}
	if len(cmd) > tailRescan {
		b += shellx.WorkBudget(tailRescan)
	}
	return b
}
