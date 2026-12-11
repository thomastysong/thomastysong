package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
	"github.com/thomastysong/thomastysong/hawkbell/internal/engine"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
	"github.com/thomastysong/thomastysong/hawkbell/internal/otelrecv"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/procmon"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// Version is the sensor version stamped on heartbeats. cmd/hawkbell sets it
// from its build information.
var Version = "dev"

// ServiceName is the Windows service name the installer registers
// (packaging/windows/install-service.ps1).
const ServiceName = "hawkbell"

// Timing of the daemon's own loops. Collector intervals come from the
// configuration.
const (
	tickEvery        = time.Second      // engine.Pipeline.Tick cadence (the engine builder asks for about 1 s)
	maintenanceEvery = 30 * time.Second // outbox/local pruning, user refresh, bundle check
	usersEvery       = time.Minute      // re-read the account list
	bundleCheckEvery = time.Minute      // notice a bundle another process installed
	stopTimeout      = 12 * time.Second // collectors must stop within this; systemd waits 20 s in all
	adapterPoll      = 2 * time.Second
)

// runEnv holds what Run takes from the operating system. Tests replace it
// to run the daemon against a fake home without root.
type runEnv struct {
	users    func() ([]platform.UserHome, error)
	disabled func() bool
	// privileged: the process can read every account's files and
	// processes (root, or CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE).
	privileged bool
	// admin: it can also create files for other accounts and chown them
	// (root): the per-account spool directories need it.
	admin      bool
	now        func() time.Time
	host       func() (event.Host, string)
	hookStatus func(c *catalog.Catalog, o hookinstall.Options) ([]hookinstall.State, error)
	// installations finds an agent's installations and their releases
	// (discovery.Installations), for hookStatus's Options.Installed.
	installations func(ctx context.Context, o discovery.Options, productID string) ([]discovery.Installation, string, error)
	stdout        io.Writer
	tick          time.Duration
	maint         time.Duration
	// perms judges who can change the data directory and the
	// configuration files (permhealth.go); nil judges nothing.
	perms func(cfg *config.Config) []DirStatus
	// stateCheck is how often the state database is checked for damage
	// (statedamage.go).
	stateCheck time.Duration

	// Test hooks; nil in production.
	onTranscriptPrimed func()
}

func defaultEnv() runEnv {
	return runEnv{
		users:         platform.Users,
		disabled:      platform.Disabled,
		privileged:    platform.IsPrivileged(),
		admin:         platform.IsAdmin(),
		now:           time.Now,
		host:          func() (event.Host, string) { return platform.HostInfo(), platform.HostIDSource() },
		hookStatus:    hookinstall.Status,
		installations: discovery.Installations,
		stdout:        os.Stdout,
		tick:          tickEvery,
		maint:         maintenanceEvery,
		perms:         permStatuses,
		stateCheck:    stateCheckEvery,
	}
}

// Run is `hawkbell run`: it wires every collector to the pipeline and blocks
// until ctx is done, then stops the collectors, closes the pipeline (which
// processes what is queued and writes a last heartbeat), flushes and closes
// the sinks and the state database, and returns. Under the Windows service
// control manager it runs as the service and also stops on its requests.
// A state database found damaged while it runs is replaced, and the daemon
// stops in the same order and starts again on the new file
// (statedamage.go).
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	applyMemoryLimit(log)
	if handled, err := runService(ctx, cfg, log); handled {
		return err
	}
	return run(ctx, cfg, log, defaultEnv())
}

func run(ctx context.Context, cfg *config.Config, log *slog.Logger, env runEnv) error {
	if cfg == nil {
		return errors.New("daemon: no configuration")
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	if cfg.DataDir == "" {
		return errors.New("daemon: data_dir is not set")
	}
	var carry stateCarry
	for {
		d, err := newDaemon(cfg, log, env)
		if err != nil {
			return err
		}
		// What the run before found: the count goes on, and a database
		// made anew because of damage may be filled from the outbox.
		if carry.damaged > 0 {
			d.board.add("state.damaged", carry.damaged)
		}
		if carry.recreated && !d.carry.recreated {
			d.carry.recreated, d.carry.oldPurges = true, carry.oldPurges
		}
		err = d.serve(ctx)
		if ctx.Err() != nil || !d.restarting() {
			return err
		}
		if err != nil {
			log.Error("hawkbell daemon stopped with errors before its restart", "error", err)
		}
		carry = d.carry
		carry.damaged = d.board.get("state.damaged")
		log.Warn("hawkbell daemon restarting on a new state database")
	}
}

// daemon is one running sensor.
type daemon struct {
	cfg     *config.Config
	log     *slog.Logger
	env     runEnv
	started time.Time

	host         event.Host
	hostIDSource string
	layout       layout

	cat    *catalog.Catalog
	policy *privacy.Policy // the daemon's own copy, for project-scan exclusions
	pipe   *engine.Pipeline
	store  *state.Store

	outbox   sink.Sink // what the pipeline writes to: files, plus stdout when configured
	files    sink.Sink // the outbox segment files
	local    sink.Sink
	pruner   *outboxPruner
	shippers []*shipperRun

	users  *userSet
	procs  *procView
	hooks  *hookView
	board  *board
	mon    *procmon.Monitor
	otel   *otelrecv.Receiver
	bundle *bundleMgr
	scans  *scanner
	trans  *transcriptRunner
	notes  *exclusionNotes // the hooks' exclusion notes, for OTel records

	// otelFailed is set once the OTLP receiver could not run, so that
	// the refresh keeps its failed surface instead of the receiver's own.
	otelFailed atomic.Bool

	markMu     sync.Mutex
	lastMark   *outboxMark // the outbox mark last written (replay.go)
	markPurged bool        // a database this outbox fed was purged (outboxMark.Purged)

	gate *killGate

	earlyMu sync.Mutex
	early   []*event.Event // health records produced before the pipeline existed

	// permProblems: the permission problems last logged, by name and
	// path (reportPermissions), so that each is logged once.
	permProblems map[string]string

	// The state database's damage check (statedamage.go). stateAside is
	// the path of a damaged file that could not be moved aside yet;
	// stateChecked, stateErrs and stateAside belong to the maintenance
	// loop once serve runs.
	stateChecked time.Time
	stateErrs    uint64 // the pipeline's state.errors at the last look
	stateSuspect atomic.Bool
	stateAside   string
	carry        stateCarry
	restart      chan struct{} // closed to restart on a new state database
	restartOnce  sync.Once

	wg sync.WaitGroup
}

// emit hands a record the daemon produced itself (health errors) to the
// pipeline, or keeps it until the pipeline exists.
func (d *daemon) emit(ev *event.Event) {
	d.earlyMu.Lock()
	if d.pipe == nil {
		if len(d.early) < 64 {
			d.early = append(d.early, ev)
		}
		d.earlyMu.Unlock()
		return
	}
	d.earlyMu.Unlock()
	d.pipe.Ingest(ev)
}

func newDaemon(cfg *config.Config, log *slog.Logger, env runEnv) (_ *daemon, err error) {
	d := &daemon{
		cfg:     cfg,
		log:     log,
		env:     env,
		started: env.now(),
		users:   newUserSet(),
		procs:   newProcView(),
		hooks:   newHookView(),
		board:   newBoard(),
		gate:    newKillGate(env.disabled, env.now),
		restart: make(chan struct{}),
	}
	d.stateChecked = d.started // openState checks the file
	d.notes = newExclusionNotes(d)
	// Anything opened before a later step fails is closed again.
	defer func() {
		if err != nil {
			d.closeStores()
		}
	}()

	d.host, d.hostIDSource = env.host()
	if cfg.HostID != "" {
		d.host.ID, d.hostIDSource = cfg.HostID, "config"
	}
	switch {
	case !env.privileged:
		log.Warn("hawkbell is not running privileged: only this account's agents are visible, and records are user-integrity")
	case !env.admin:
		// The node sensor: uid 65532 with CAP_DAC_READ_SEARCH and
		// CAP_SYS_PTRACE reads every account but owns only its own files.
		log.Info("hawkbell reads every account through capabilities but does not run as root: spool directories are made for this account only")
	}

	if d.layout, err = prepareLayout(cfg, env.admin, log); err != nil {
		return nil, err
	}
	d.reportPermissions()
	if err := d.refreshUsers(); err != nil {
		log.Warn("account list unavailable", "error", err)
	}

	if d.cat, err = catalog.Load(); err != nil {
		return nil, fmt.Errorf("daemon: catalog: %w", err)
	}
	d.bundle = newBundleMgr(d)
	set, bundleVer := d.bundle.initial()

	if d.policy, err = engine.PolicyFromConfig(cfg); err != nil {
		return nil, fmt.Errorf("daemon: privacy: %w", err)
	}
	if err := d.openSinks(); err != nil {
		return nil, err
	}
	if st, serr := d.openState(cfg.StateDB()); serr != nil {
		// The sensor keeps collecting and shipping without its state
		// database; Fleet's freshness policy fails, which is the signal.
		log.Error("state database unavailable; Fleet tables will not be updated", "path", cfg.StateDB(), "error", serr)
		d.board.add("state.open_failed", 1)
	} else if err := d.useStore(st); err != nil {
		st.Close()
		return nil, fmt.Errorf("daemon: privacy: %w", err)
	}

	// The identity key keys every content-derived id (engine identity.go)
	// and the argument digest of process.exec ids, so that a restarted
	// sensor gives the live processes it reports again the ids they had.
	// The scanner keys its change digests with it too. It is loaded once
	// here; when it cannot be used, procmon and the scanner run with their
	// own per-process keys, and the pipeline tries again and reports the
	// failure (identity.key_errors).
	idKey, keyErr := engine.LoadOrCreateIdentityKey(engine.IdentityKeyPath(cfg))
	if keyErr != nil {
		log.Warn("identity key unavailable; ids hold for this run only", "error", keyErr)
		idKey = nil
	}

	if config.On(cfg.Sources.Processes.Enabled, true) {
		d.mon = procmon.New(procmon.Options{
			Catalog:         d.cat,
			Idle:            cfg.Sources.Processes.Idle.D(),
			Active:          cfg.Sources.Processes.Active.D(),
			Emit:            func(ev *event.Event) { d.ingest(ev) },
			HostRoot:        cfg.HostRoot,
			ExecEvents:      config.On(cfg.Sources.Processes.ExecEvents, true),
			OsquerySocket:   cfg.Sources.OsqueryExec.Socket,
			OsqueryInterval: cfg.Sources.OsqueryExec.Interval.D(),
			NoOsquery:       !config.On(cfg.Sources.OsqueryExec.Enabled, true),
			SelfExes:        selfExePaths(cfg.HostRoot, runtime.GOOS),
			IDKey:           idKey,
		})
	}
	if cfg.Sources.OTLP.Enabled {
		d.otel = otelrecv.New(otelrecv.Options{
			Addr: cfg.Sources.OTLP.Addr,
			Emit: func(ev *event.Event) { d.ingest(ev) },
		})
	}

	pipe, err := engine.New(engine.Options{
		Config:         cfg,
		Catalog:        d.cat,
		Rules:          set,
		Outbox:         d.outbox,
		Local:          d.local,
		State:          d.store,
		Host:           d.host,
		Mode:           engine.ModeDaemon,
		Now:            env.now,
		Hooked:         d.hooks.lookup,
		RootSaw:        d.procs.rootSaw,
		SensorVersion:  Version,
		BundleVersion:  bundleVer,
		HostIDSource:   d.hostIDSource,
		Disabled:       env.disabled,
		Surfaces:       d.board.surfaces,
		Gauges:         d.gauges,
		HomeOf:         d.users.homeOf,
		ExclusionNoted: d.notes.noted,
		IdentityKey:    idKey,
	})
	if err != nil {
		return nil, fmt.Errorf("daemon: pipeline: %w", err)
	}
	d.earlyMu.Lock()
	d.pipe = pipe
	early := d.early
	d.early = nil
	d.earlyMu.Unlock()
	if len(early) > 0 {
		d.pipe.Ingest(early...)
	}
	d.scans = newScanner(d)
	d.scans.changeKey = idKey
	d.trans = newTranscriptRunner(d)
	return d, nil
}

// releaseSettle is how long collectors keep their records back after the
// kill switch is released: the pipeline caches its view of the switch for
// up to a second (engine disabledTTL) and drops what it is handed meanwhile.
const releaseSettle = 2 * time.Second

// killGate is the collectors' view of the kill switch.
type killGate struct {
	disabled func() bool
	now      func() time.Time
	mu       sync.Mutex
	wasOff   bool
	until    time.Time
}

func newKillGate(disabled func() bool, now func() time.Time) *killGate {
	return &killGate{disabled: disabled, now: now}
}

// state reports whether the switch is on, and whether it was released so
// recently that records must not be handed to the pipeline yet.
func (g *killGate) state() (off, settling bool) {
	off = g.disabled()
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if off {
		g.wasOff = true
		return true, false
	}
	if g.wasOff {
		g.wasOff = false
		g.until = now.Add(releaseSettle)
	}
	return false, now.Before(g.until)
}

// idle is true while collectors must not hand records over.
func (g *killGate) idle() bool {
	off, settling := g.state()
	return off || settling
}

// ingest hands collector output to the pipeline. The pipeline owns the
// events from then on, so the daemon looks at what it needs (session
// working directories for project scans) before.
func (d *daemon) ingest(evs ...*event.Event) {
	if len(evs) == 0 {
		return
	}
	if d.scans != nil {
		d.scans.noteSessions(evs)
	}
	d.pipe.Ingest(evs...)
}

// ingestWait is ingest for the collectors that follow files and keep their
// place in them with a checkpoint (session logs, hook spools): a full queue
// is no reason for them to lose records, so they wait for room instead of
// letting the overflow be dropped. It returns how many records the
// pipeline took: all of them, unless ctx ended or the pipeline closed
// first.
func (d *daemon) ingestWait(ctx context.Context, evs ...*event.Event) int {
	if len(evs) == 0 {
		return 0
	}
	if d.scans != nil {
		d.scans.noteSessions(evs)
	}
	return d.pipe.IngestWait(ctx, evs...)
}

// serve runs until ctx is done, then shuts down in order.
func (d *daemon) serve(ctx context.Context) error {
	collectCtx, stopCollectors := context.WithCancel(ctx)
	shipCtx, stopShippers := context.WithCancel(context.Background())
	defer stopShippers()
	d.log.Info("hawkbell daemon started", "version", Version, "data_dir", d.cfg.DataDir,
		"host_id_source", d.hostIDSource, "privileged", d.env.privileged, "profile", d.cfg.Privacy.Profile)

	// Before any collector runs: findings a kill left in the outbox but
	// not in the state database are written there first (replay.go).
	d.replayOutbox(ctx)
	d.markOutbox(ctx, true)
	d.start(collectCtx, "tick", d.tickLoop)
	d.start(collectCtx, "maintenance", d.maintenanceLoop)
	spoolR := newSpoolRunner(d)
	d.start(collectCtx, "spool", spoolR.run)
	d.start(collectCtx, "transcripts", d.trans.run)
	d.start(collectCtx, "adapters", newAdapterRunner(d).run)
	d.start(collectCtx, "scan", d.scans.run)
	d.start(collectCtx, "projects", d.scans.projectWorker)
	d.start(collectCtx, "bundle", d.bundle.run)
	if d.mon != nil {
		d.start(collectCtx, "processes", d.runMonitor)
	} else {
		d.board.surface(event.SurfaceStatus{Name: "processes", Status: "disabled", Reason: "config"})
	}
	if d.otel != nil {
		d.start(collectCtx, "otel", d.runOTel)
		// Only telemetry is dropped on a hook's note; with the host's
		// file system mounted elsewhere (node mode) the spools are not
		// read at all.
		if d.cfg.HostRoot == "" {
			d.start(collectCtx, "notes", d.notes.run)
		}
	}
	var shipWG sync.WaitGroup
	for _, s := range d.shippers {
		s := s
		shipWG.Add(1)
		go func() {
			defer shipWG.Done()
			s.run(shipCtx, d)
		}()
	}

	select {
	case <-ctx.Done():
		d.log.Info("hawkbell daemon stopping")
	case <-d.restart:
		d.log.Info("hawkbell daemon stopping for a restart on a new state database")
	}
	stopCollectors()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(stopTimeout):
		// A collector stuck in a system call must not keep the records
		// already queued from being flushed.
		d.log.Error("collectors did not stop in time; flushing anyway")
	}

	// Hook records appended since the spool reader's last poll are read
	// once more, so that the heartbeat written at shutdown counts them
	// and the next start does not read them again.
	spoolR.final()
	// The heartbeat written at shutdown carries the receiver's final counts.
	d.refreshOTel()
	var errs []error
	if err := d.pipe.Close(); err != nil {
		errs = append(errs, fmt.Errorf("pipeline: %w", err))
	} else {
		// Everything is written: the next start has nothing to replay.
		d.markOutbox(context.Background(), false)
	}
	spoolR.commit()
	d.trans.commit()
	stopShippers()
	shipWG.Wait()
	if err := d.closeStores(); err != nil {
		errs = append(errs, err)
	}
	d.log.Info("hawkbell daemon stopped")
	return errors.Join(errs...)
}

// closeStores flushes and closes the sinks and the state database.
func (d *daemon) closeStores() error {
	var errs []error
	if d.outbox != nil {
		if err := d.outbox.Close(); err != nil && !errors.Is(err, sink.ErrClosed) {
			errs = append(errs, fmt.Errorf("outbox: %w", err))
		}
		d.outbox = nil
	}
	if d.local != nil {
		if err := d.local.Close(); err != nil && !errors.Is(err, sink.ErrClosed) {
			errs = append(errs, fmt.Errorf("local ring: %w", err))
		}
		d.local = nil
	}
	for _, s := range d.shippers {
		if s.dst != nil {
			_ = s.dst.Close()
		}
	}
	if d.store != nil {
		if err := d.store.Close(); err != nil {
			errs = append(errs, fmt.Errorf("state: %w", err))
		}
		d.store = nil
	}
	return errors.Join(errs...)
}

// start runs fn in its own goroutine and restarts it after a panic or an
// error, with backoff, until ctx is done: one broken collector must not
// take the sensor down.
func (d *daemon) start(ctx context.Context, name string, fn func(context.Context) error) {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		backoff := time.Second
		for {
			err := d.guard(ctx, name, fn)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				d.log.Error("collector failed; restarting", "collector", name, "error", err, "in", backoff)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}()
}

func (d *daemon) guard(ctx context.Context, name string, fn func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			d.board.add("daemon.panics", 1)
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(ctx)
}

// tickLoop drives the pipeline's timers about once a second.
func (d *daemon) tickLoop(ctx context.Context) error {
	t := time.NewTicker(d.env.tick)
	defer t.Stop()
	d.refreshProcs()
	d.refreshOTel()
	d.pipe.Tick(d.env.now())
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			d.refreshProcs()
			d.refreshOTel()
			d.pipe.Tick(d.env.now())
		}
	}
}

// maintenanceLoop keeps the local stores within their limits and notices
// account and bundle changes.
func (d *daemon) maintenanceLoop(ctx context.Context) error {
	t := time.NewTicker(d.env.maint)
	defer t.Stop()
	var lastUsers, lastStatePrune, lastBundle time.Time
	lastPerms := d.started // judged at start (newDaemon)
	d.pruneOutbox(d.env.now())
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		now := d.env.now()
		d.releaseOutbox()
		d.pruneOutbox(now)
		if p, ok := d.local.(sink.Pruner); ok {
			if err := p.Prune(); err != nil {
				d.board.add("local.prune_errors", 1)
			}
		}
		if now.Sub(lastUsers) >= usersEvery {
			lastUsers = now
			if err := d.refreshUsers(); err != nil {
				d.log.Warn("account list unavailable", "error", err)
			}
		}
		if d.store != nil && now.Sub(lastStatePrune) >= d.cfg.Heartbeat.D() {
			lastStatePrune = now
			if err := d.store.Prune(now, state.Retention{
				Detections: d.cfg.Retention.Detections.D(),
				Sessions:   d.cfg.Retention.Sessions.D(),
			}); err != nil {
				d.board.add("state.prune_errors", 1)
				d.log.Warn("state prune failed", "error", err)
				d.noteStateErr(err)
			}
		}
		if d.watchState(ctx, now) {
			continue // restarting: this run writes nothing more
		}
		d.reportEvictions()
		d.reportTornTails()
		d.markOutbox(ctx, true)
		if now.Sub(lastBundle) >= bundleCheckEvery {
			lastBundle = now
			d.bundle.check()
		}
		if now.Sub(lastPerms) >= permsEvery(d.cfg) {
			lastPerms = now
			d.reportPermissions()
		}
	}
}

// releaseOutbox has the outbox sink give back descriptors it holds on
// segments whose hour is over, before the pruner runs: a segment the pruner
// removes while the sink still has it open would stay on disk, unlinked,
// until the stream's next record. The sink's own retention is switched off
// for the outbox (openSinks), so its Prune deletes nothing.
func (d *daemon) releaseOutbox() {
	if p, ok := d.files.(sink.Pruner); ok {
		if err := p.Prune(); err != nil {
			d.board.add("outbox.prune_errors", 1)
		}
	}
}

// reportTornTails publishes outbox.torn_tails: segments found ending in a
// fragment of a record that an earlier process could not finish writing
// (disk full). The record after it is intact; the fragment is one
// unreadable line a shipper will report.
func (d *daemon) reportTornTails() {
	if t, ok := d.files.(interface{ TornTails() uint64 }); ok {
		if n := t.TornTails(); n > 0 {
			d.board.set("outbox.torn_tails", n)
		}
	}
}

// gauges is engine.Options.Gauges: the board's counters, after the ones
// that are read from the sink and the state store were brought up to date,
// so that a heartbeat does not report them one maintenance pass late (or
// never, for a daemon that stops before its first pass). Both reads take
// no lock the pipeline could be waiting behind.
func (d *daemon) gauges() map[string]uint64 {
	d.reportEvictions()
	d.reportTornTails()
	return d.board.counters()
}

// reportEvictions publishes how many rows the state database's row caps
// have dropped since start, per table (state.evicted.<table>). A table
// osquery reads is capped, so a flood of rows pushes older ones out; that
// must be visible in the heartbeat, not only as rows missing from Fleet.
func (d *daemon) reportEvictions() {
	if d.store == nil {
		return
	}
	for table, n := range d.store.Evicted() {
		d.board.set("state.evicted."+table, n)
	}
}

// pruneOutbox runs one pruning pass and reports unread data it dropped.
func (d *daemon) pruneOutbox(now time.Time) {
	if d.pruner == nil {
		return
	}
	res := d.pruner.prune(now)
	d.recordPrune(res)
	if res.unread.events > 0 || res.unread.bytes > 0 {
		d.emit(droppedUnshippedEvent(now, res.unread))
		d.log.Warn("outbox byte cap dropped data no consumer had read",
			"bytes", res.unread.bytes, "records", res.unread.events, "segments", res.unread.segments)
	}
}

// refreshUsers re-reads the account list, makes sure every account has its
// private spool directory, and publishes the list.
func (d *daemon) refreshUsers() error {
	list, err := d.env.users()
	if err != nil {
		return err
	}
	if !d.env.privileged {
		list = ownAccount(list, currentUID(), os.UserHomeDir)
	}
	for _, u := range list {
		if err := ensureUserSpool(d.layout, u, d.env.admin); err != nil {
			d.board.add("spool.dir_errors", 1)
			d.log.Warn("cannot prepare spool directory", "uid", u.UID, "error", err)
		}
	}
	d.users.set(list)
	d.board.set("users", uint64(len(list)))
	return nil
}

// ownAccount keeps the caller's own account: unprivileged, only its home is
// ours to read. uid is currentUID(): the numeric uid on POSIX and the SID
// on Windows, where os.Geteuid is always -1 and platform.Users names the
// account by SID. When the process's own identity cannot be read, the home
// directory decides.
func ownAccount(list []platform.UserHome, uid string, home func() (string, error)) []platform.UserHome {
	var kept []platform.UserHome
	if uid != "" {
		for _, u := range list {
			if u.UID == uid || u.UID == "" {
				kept = append(kept, u)
			}
		}
		return kept
	}
	h, err := home()
	if err != nil || h == "" {
		return nil
	}
	for _, u := range list {
		if u.Home != "" && filepath.Clean(u.Home) == filepath.Clean(h) {
			kept = append(kept, u)
		}
	}
	return kept
}

func (d *daemon) runMonitor(ctx context.Context) error {
	return d.mon.Run(ctx)
}

func (d *daemon) runOTel(ctx context.Context) error {
	err := d.otel.Run(ctx)
	if err != nil {
		d.otelFailed.Store(true)
		d.board.surface(event.SurfaceStatus{Name: "otel", Status: "failed", Reason: "listen"})
		// A refused address does not get better by retrying every few
		// seconds; wait for the configuration to change (restart).
		d.log.Error("OTLP receiver cannot run", "addr", d.cfg.Sources.OTLP.Addr, "error", err)
		<-ctx.Done()
		return nil
	}
	return nil
}

// refreshProcs copies what the monitor knows into the views the pipeline
// reads under its own lock, so the pipeline never calls into the monitor.
func (d *daemon) refreshProcs() {
	if d.mon == nil {
		return
	}
	agents := d.mon.Agents()
	d.procs.set(agents, d.users)
	cwds := make([]agentCWD, 0, len(agents))
	for _, a := range agents {
		if a.CWD != "" {
			cwds = append(cwds, agentCWD{agent: a.AgentID, cwd: a.CWD, user: a.User, pid: a.PID})
		}
	}
	d.scans.noteAgents(cwds)
	st := d.mon.Stats()
	d.board.surface(monitorSurface(st))
	if config.On(d.cfg.Sources.OsqueryExec.Enabled, true) {
		d.board.surface(osquerySurface(st))
	}
	d.board.set("procmon.roots", uint64(st.Roots))
	d.board.set("procmon.exec_healthy", boolGauge(st.ExecHealthy))
	d.board.set("procmon.rate_dropped", st.RateDropped)
	d.board.set("procmon.queue_dropped", st.QueueDropped)
	d.board.set("procmon.overflows", st.Overflows)
	d.board.set("procmon.read_misses", st.ReadMisses)
	d.board.set("procmon.self_excluded", st.SelfExcluded)
	d.board.set("procmon.stable_ids", boolGauge(st.StableIDs))
	// A sensor missing the privilege to look into other accounts'
	// processes (no root, no CAP_SYS_PTRACE) shows it here.
	d.board.set("procs_total", st.ProcsTotal)
	d.board.set("procs_unreadable", st.ProcsUnreadable)
	// Of those: pids it may not even identify (/proc mounted hidepid=1),
	// and protected processes no privilege opens (procmon Stats).
	d.board.set("procs_hidden", st.ProcsHidden)
	d.board.set("procs_protected", st.ProcsProtected)
	for _, s := range d.shippers {
		s.report(d.board)
	}
}

// refreshOTel copies the OTLP receiver's state into the heartbeat: its
// surface (protobuf exports, unknown event names), the log export requests
// it converted, and how many of those came from a sender whose account it
// could not establish (always outside Linux). Their records count as
// unauthenticated: their hook-run counts can raise a signal, not the
// hook-bypass finding (internal/otelrecv, internal/engine attribution.go).
// It does not depend on the process monitor, which a deployment can turn
// off.
func (d *daemon) refreshOTel() {
	if d.otel == nil || d.otelFailed.Load() {
		return
	}
	st := d.otel.Stats()
	d.board.surface(d.otel.Surface())
	d.board.set("otlp.requests", st.Requests)
	d.board.set("otlp.peer_unknown", st.PeerUnknown)
}

// selfExePaths are the installed locations of the hawkbell binary the
// agents' hooks run (packaging: deb/rpm /usr/bin/hawkbell, macOS pkg
// /usr/local/bin/hawkbell, the Windows installer %ProgramFiles%\hawkbell), for
// the process monitor to recognise hawkbell's own hook processes. The monitor
// uses a path only when only root can change what it names
// (platform.TrustedPath), and compares the running image with it by file
// identity (procmon self.go), so listing a path that does not exist, holds
// something else or sits in a directory another account can write to
// (/usr/local/bin on Intel Macs with Homebrew) hides nothing. With a host
// root the host's copies are looked at under it.
func selfExePaths(hostRoot, goos string) []string {
	var paths []string
	switch goos {
	case "windows":
		if pf := os.Getenv("ProgramFiles"); pf != "" && filepath.IsAbs(pf) {
			paths = append(paths, filepath.Join(pf, "hawkbell", "hawkbell.exe"))
		}
	case "darwin":
		paths = append(paths, "/usr/local/bin/hawkbell")
	default:
		paths = append(paths, "/usr/bin/hawkbell", "/usr/local/bin/hawkbell")
	}
	if hostRoot != "" && goos != "windows" {
		for i, p := range paths {
			paths[i] = filepath.Join(hostRoot, p)
		}
	}
	return paths
}

func boolGauge(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// osquerySurface renders the osquery exec provider (internal/osqexec,
// run by the monitor): event | unavailable | error:<reason>.
func osquerySurface(st procmon.Stats) event.SurfaceStatus {
	s := event.SurfaceStatus{Name: "osquery", Status: "ok", Events: st.OsqueryEvts}
	switch {
	case st.Disabled:
		s.Status, s.Reason = "disabled", "kill_switch"
	case st.Osquery == "event" || st.Source == procmon.SourceOsquery:
	case st.Osquery == "" || st.Osquery == "unavailable":
		s.Status, s.Reason = "disabled", "unavailable"
	default:
		s.Status, s.Reason = "failed", "error"
	}
	return s
}

// monitorSurface renders the process monitor's state for the heartbeat.
func monitorSurface(st procmon.Stats) event.SurfaceStatus {
	s := event.SurfaceStatus{Name: "processes", Status: "ok", Errors: st.Errors}
	switch {
	case st.Disabled:
		s.Status, s.Reason = "disabled", "kill_switch"
	case st.Source == procmon.SourcePoll:
		// Polling sees agents but is not exec ground truth.
		s.Status, s.Reason = "degraded", "exec_source_poll"
	case !st.ExecHealthy && !st.LastCanary.IsZero():
		s.Status, s.Reason = "degraded", "exec_selftest_failed"
	case st.ProcsUnreadable > st.ProcsProtected:
		// Processes it may not look into for want of a privilege: their
		// agents are invisible. Protected processes (Windows protected
		// processes, a sandbox's init) refuse a fully privileged sensor
		// too and would keep the surface degraded forever; they are only
		// counted (procs_protected).
		s.Status, s.Reason = "degraded", "procs_unreadable"
	}
	if !st.LastCanary.IsZero() {
		s.LastEvent = event.At(st.LastCanary)
	}
	return s
}
