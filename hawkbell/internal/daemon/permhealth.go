package daemon

import (
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// The running daemon makes the judgement `hawkbell doctor` makes of who
// can change the data directory, hawkbell.yaml and the kill switch
// (judgeACL, dirstat_windows.go) and puts it in the heartbeat, so that
// Fleet sees a configuration others can write without anyone running
// doctor on the host. Only Windows judges owners and access lists: there
// the daemon leaves the data directory's access list to the installer,
// and the hook reads its configuration from it.
const (
	// permInsecureCounter counts the objects an account other than
	// SYSTEM and Administrators can change (Problem InsecurePermissions).
	permInsecureCounter = "permissions.insecure"
	// permUnconfirmedCounter counts those whose owner or writers could
	// not all be confirmed as administrators (Problem notConfirmed).
	permUnconfirmedCounter = "permissions.unconfirmed"
)

// permStatuses is runEnv.perms in production: the data directory and the
// configuration files judged as Status judges them, or nil where the
// platform judges none (configFileStatuses is set on Windows only).
func permStatuses(cfg *config.Config) []DirStatus {
	if configFileStatuses == nil {
		return nil
	}
	out := []DirStatus{checkDir("data", cfg.DataDir, dirData, "")}
	return append(out, configFileStatuses(cfg, platform.DefaultDirs().Config)...)
}

// permsEvery is how often the judgement is made again: as often as the
// inventory scan runs (sources.scan.interval, an hour by default), scans
// switched on or not. An access list changes rarely, and judging one can
// look accounts up in a domain.
func permsEvery(cfg *config.Config) time.Duration {
	if iv := cfg.Sources.Scan.Interval.D(); iv >= time.Minute {
		return iv
	}
	return time.Hour
}

// reportPermissions sets the permission counters and logs each problem
// once: when it appears or its text changes, and once more when it is
// gone. Called at start, after the layout is prepared, and from the
// maintenance loop; never concurrently.
func (d *daemon) reportPermissions() {
	if d.env.perms == nil {
		return
	}
	var insecure, unsure uint64
	seen := map[string]string{}
	for _, s := range d.env.perms(d.cfg) {
		if s.Problem == "" {
			continue
		}
		switch {
		case strings.HasPrefix(s.Problem, InsecurePermissions):
			insecure++
		case strings.HasPrefix(s.Problem, notConfirmed):
			unsure++
		}
		key := s.Name + "\x00" + s.Path
		seen[key] = s.Problem
		if d.permProblems[key] != s.Problem {
			d.log.Warn("permission problem", "name", s.Name, "path", s.Path, "problem", s.Problem)
		}
	}
	for key := range d.permProblems {
		if _, ok := seen[key]; !ok {
			name, path, _ := strings.Cut(key, "\x00")
			d.log.Info("permission problem resolved", "name", name, "path", path)
		}
	}
	d.permProblems = seen
	d.board.set(permInsecureCounter, insecure)
	d.board.set(permUnconfirmedCounter, unsure)
}
