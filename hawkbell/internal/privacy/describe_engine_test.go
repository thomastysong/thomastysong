package privacy_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/engine"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// `hawkbell privacy show` says where and for how long the daemon remembers
// excluded sessions, and the file and the time are the engine's own.
func TestDescribeExcludedSessionsFile(t *testing.T) {
	for _, ex := range []privacy.Exclusions{{Paths: []string{"~/personal/**"}}, {Repos: []string{"github.com/alice/*"}}, {Users: []string{"svc-*"}}} {
		text := strings.Join((&privacy.Policy{Exclude: ex}).Describe(), "\n")
		days := int(engine.ExcludedKeep / (24 * time.Hour))
		for _, want := range []string{
			"checkpoints/" + engine.ExcludedFile,
			fmt.Sprintf("for %d days after a session's last record", days),
			"excluded across its restarts",
			"no session id, path, repository or account",
			"Removing that file",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%q is not said:\n%s", want, text)
			}
		}
		if strings.Contains(text, "in memory only") {
			t.Errorf("still says the service keeps excluded sessions in memory only:\n%s", text)
		}
	}
	if none := strings.Join((&privacy.Policy{}).Describe(), "\n"); strings.Contains(none, engine.ExcludedFile) {
		t.Errorf("no exclusions, but the file is described:\n%s", none)
	}
}
