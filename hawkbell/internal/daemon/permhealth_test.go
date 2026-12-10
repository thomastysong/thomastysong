package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform/winacl"
)

// lockedBuffer is a log destination the maintenance loop's goroutine and
// the test can share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

// The running daemon puts the judgement doctor makes of the data
// directory, hawkbell.yaml and the kill switch in its heartbeat, and logs
// each problem once. The judge is injected and fed the security
// descriptors as SDDL text, so this runs on every OS; reading the
// descriptors themselves is Windows code (dirstat_windows.go).
func TestDaemonReportsPermissionJudgement(t *testing.T) {
	const (
		user  = "S-1-5-21-11-22-33-1001"
		entra = "S-1-12-1-111-222-333-444"

		installer   = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)"
		usersModify = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)"
		entraOwned  = "O:" + entra + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
		userOwned   = "O:" + user + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	)
	classify := func(sid string) winacl.Trust {
		if sid == user {
			return winacl.NotAdmin
		}
		return winacl.Unknown
	}
	dataPath := `C:\ProgramData\hawkbell`
	yamlPath := dataPath + `\hawkbell.yaml`
	killPath := dataPath + `\disabled`

	var mu sync.Mutex
	acl := map[string]string{"data": usersModify, "hawkbell.yaml": installer, "kill switch": entraOwned}
	calls := 0
	judge := func(*config.Config) []DirStatus {
		mu.Lock()
		defer mu.Unlock()
		calls++
		var out []DirStatus
		for _, o := range []struct{ name, path string }{{"data", dataPath}, {"hawkbell.yaml", yamlPath}, {"kill switch", killPath}} {
			d := DirStatus{Name: o.name, Path: o.path, Exists: true}
			judgeACL(&d, acl[o.name], "RISK", classify)
			d.OK = d.Problem == ""
			out = append(out, d)
		}
		return out
	}
	set := func(name, sddl string) {
		mu.Lock()
		acl[name] = sddl
		mu.Unlock()
	}
	judged := func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}

	f := newFixture(t)
	env := f.env()
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	env.now = func() time.Time { return time.Unix(0, clock.Load()) }
	env.perms = judge
	logged := &lockedBuffer{}
	d, err := newDaemon(f.cfg, slog.New(slog.NewTextHandler(logged, nil)), env)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = d.pipe.Close()
		_ = d.closeStores()
	}()
	counts := func(when string, insecure, unsure uint64) {
		t.Helper()
		g := d.gauges() // what the heartbeat carries
		if g[permInsecureCounter] != insecure || g[permUnconfirmedCounter] != unsure {
			t.Errorf("%s: %s = %d, %s = %d; want %d and %d", when,
				permInsecureCounter, g[permInsecureCounter], permUnconfirmedCounter, g[permUnconfirmedCounter], insecure, unsure)
		}
	}
	warned := func(when, path string, want int) {
		t.Helper()
		if n := logged.count(`msg="permission problem" name=`); n != want {
			t.Errorf("%s: %d permission warnings, want %d", when, n, want)
		}
		if path != "" && logged.count("path="+path+" problem=") == 0 {
			t.Errorf("%s: no warning names %s", when, path)
		}
	}

	// At start, before any collector runs.
	if judged() != 1 {
		t.Fatalf("judged %d times at start, want once", judged())
	}
	counts("at start", 1, 1)
	warned("at start", dataPath, 2)
	if logged.count(`problem="`+InsecurePermissions+": ") != 1 {
		t.Error("the warning does not carry the problem")
	}

	// Unchanged: counted again, logged once only.
	d.reportPermissions()
	counts("unchanged", 1, 1)
	warned("unchanged", "", 2)

	// The installer's access list put back on the data directory.
	set("data", installer)
	d.reportPermissions()
	counts("data directory repaired", 0, 1)
	warned("data directory repaired", "", 2)
	if logged.count(`msg="permission problem resolved" name=data`) != 1 {
		t.Error("the repair is not logged")
	}

	// The kill switch is taken over by a standard account: a new problem
	// for the same file is logged again.
	set("kill switch", userOwned)
	d.reportPermissions()
	counts("kill switch owned by a standard account", 1, 0)
	warned("kill switch owned by a standard account", killPath, 3)

	// The maintenance loop judges again at the scan interval, not on
	// every pass.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = d.maintenanceLoop(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	before := judged()
	time.Sleep(5 * env.maint)
	if judged() != before {
		t.Fatalf("judged %d more times within the scan interval", judged()-before)
	}
	set("data", usersModify)
	clock.Add(int64(permsEvery(f.cfg) + time.Second))
	deadline := time.Now().Add(10 * time.Second)
	for judged() == before && time.Now().Before(deadline) {
		time.Sleep(env.maint / 2)
	}
	if judged() == before {
		t.Fatal("not judged again after the scan interval")
	}
	cancel()
	<-done
	counts("after the scan interval", 2, 0)
	warned("after the scan interval", dataPath, 4)
}

// Where nothing judges owners and access lists, the daemon publishes no
// permission counters (an absent counter is not a clean bill).
func TestPermissionCountersOnlyWhereJudged(t *testing.T) {
	f := newFixture(t)
	if got := permStatuses(f.cfg); (configFileStatuses == nil) != (got == nil) {
		t.Fatalf("permStatuses = %+v with configFileStatuses set: %v", got, configFileStatuses != nil)
	} else if got != nil && (got[0].Name != "data" || filepath.Clean(got[0].Path) != filepath.Clean(f.cfg.DataDir)) {
		t.Errorf("the data directory is not judged first: %+v", got[0])
	}
	env := f.env()
	env.perms = nil
	d, err := newDaemon(f.cfg, slog.New(slog.NewTextHandler(&lockedBuffer{}, nil)), env)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = d.pipe.Close()
		_ = d.closeStores()
	}()
	g := d.gauges()
	for _, c := range []string{permInsecureCounter, permUnconfirmedCounter} {
		if _, ok := g[c]; ok {
			t.Errorf("%s published without a judge", c)
		}
	}
}
