package engine

import (
	"container/list"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// Pipeline is the detection pipeline of one hawkbell process.
type Pipeline struct {
	o         Options
	cfg       *config.Config
	pol       *privacy.Policy
	mode      string
	integrity event.Integrity
	forceHost bool
	writer    string
	started   time.Time
	minRank   int
	contextN  int
	rate      float64
	burst     float64
	labels    map[string]string // operator labels from config.Labels
	streamsOK map[string]bool   // nil: every stream ships
	homes     *homeCache
	bl        *Baseline
	blPath    string
	disabled  func() bool
	async     bool
	ruleOpts  rules.Options
	salt      []byte // per-process key for local-only dedup keys
	idKey     []byte // identity key: Options.IdentityKey, the daemon's key file or the per-process key (identity.go)
	keyStored bool   // idKey outlives the process (configured or read from the key file)

	// ingest side (no processing lock)
	qmu      sync.Mutex
	queue    []queued
	qcap     int
	qclosed  bool   // set under qmu by Close before its final drain
	qseq     uint64 // hand-off number of the last record queued (queued.seq)
	qwait    int    // records in the queue from collectors that wait (handoff.go)
	written  atomic.Uint64
	wake     chan struct{}
	done     chan struct{}
	wg       sync.WaitGroup
	closed   atomic.Bool
	closeErr error
	once     sync.Once

	disAt  atomic.Int64 // unix nanos of the cached kill-switch reading
	disVal atomic.Bool

	ingested, queueDropped, disabledDropped, closedDropped, bytesDropped atomic.Uint64

	// ubytes and wbytes are what the records of the collectors that cannot
	// wait and of those that wait hold from being queued until processed
	// (maxQueueBytes); added under qmu, released by the worker.
	ubytes, wbytes atomic.Int64

	// processing side, guarded by pmu
	pmu   sync.Mutex
	taken uint64 // qseq when the queue was last taken; written follows it once the round's output is written
	// tickBy is set while Tick evaluates the queue and the records whose
	// wait has ended (evaluateDue): from then on, it drops OTLP records
	// instead (overrun).
	tickBy     time.Time
	tickBudget time.Duration
	// flushEvery is how long a round processes records before it writes
	// what they produced (roundFlushEvery).
	flushEvery time.Duration
	set        *rules.Set
	eng        *rules.Engine
	rulesVer   string
	rulesHash  string
	bundleVer  string

	sessions   map[string]*list.Element // of *session, in its account's list
	accts      map[string]*list.List    // account -> its sessions, most recently used first; sessionSeq orders use across them (session.go)
	sessionSeq uint64
	excluded   map[string][]string // session key -> tags of the rules that excluded it
	exclMem    *excludedMemory     // excluded sessions across restarts (excluded.go)
	exclRules  []exclRule          // the configured exclusion rules, one by one
	corr       *correlator
	cov        map[covKey]*covEntry
	covPerUser map[string]int
	procs      map[string]*proc
	buckets    map[string]*bucket // activity buckets without a session, and per account
	mcpDefs    map[mcpDefKey]string

	// OTel attribution (attribution.go)
	attrIdx     map[string]map[string]struct{} // attribution key -> live session keys
	attrExcl    map[string]string              // telemetry key -> account whose excluded record noted it
	pending     []*pendingRec
	pendingKeys map[string]int
	// pendingBytes is what the waiting OTel records hold (maxHeldBytes).
	pendingBytes int
	adopt        []string

	outbox   []*event.Event
	local    []*event.Event
	stateQ   []*event.Event
	streams  map[string]*streamStat
	seq      map[string]uint64
	lseq     map[string]uint64
	surfaces map[event.Source]*surfaceStat
	ctr      counters
	// ringBytes is what all sessions' context rings hold (pushContext).
	ringBytes int

	lastHeartbeat time.Time
	lastBLSave    time.Time
	lastWriteErr  string
}

// New validates the options and returns a running Pipeline. In daemon mode
// a worker goroutine processes the ingest queue; in every other mode Ingest
// processes synchronously in the caller's goroutine.
func New(o Options) (*Pipeline, error) {
	if o.Outbox == nil {
		return nil, errNoOutbox
	}
	cfg := o.Config
	if cfg == nil {
		cfg = config.Default("")
	}
	if o.Mode == "" {
		o.Mode = ModeDaemon
	}
	if !validMode(o.Mode) {
		return nil, fmt.Errorf("engine: unknown mode %q", o.Mode)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Integrity == "" {
		o.Integrity = event.IntegrityUser
		if platform.IsPrivileged() {
			o.Integrity = event.IntegrityRoot
		}
	}
	if o.Integrity != event.IntegrityRoot && o.Integrity != event.IntegrityUser {
		return nil, fmt.Errorf("engine: integrity %q: want root or user", o.Integrity)
	}
	if o.SensorVersion == "" {
		o.SensorVersion = "dev"
	}
	minClass := cfg.Rules.MinClass
	if minClass == "" {
		minClass = event.ClassFinding
	}
	if !validClass(minClass) {
		return nil, fmt.Errorf("rules.min_class %q: want signal, finding or alert", minClass)
	}
	set, err := ruleSet(o.Rules, cfg.Rules.Disable)
	if err != nil {
		return nil, err
	}
	var pol *privacy.Policy
	if o.Policy == nil {
		if pol, err = PolicyFromConfig(cfg); err != nil {
			return nil, err
		}
	} else {
		c := *o.Policy // the caller's policy is not modified
		pol = &c
		if pol.MaxLine == 0 {
			pol.MaxLine = cfg.Output.MaxLine
		}
	}
	sups, err := suppressions(cfg.Rules.Suppressions)
	if err != nil {
		return nil, err
	}
	keyIn, keyStored := o.IdentityKey, len(o.IdentityKey) > 0
	var keyErr error
	if !keyStored {
		// The daemon's identities must hold across restarts: it keeps its
		// key under the checkpoint directory (identity.go).
		if path := identityKeyPath(cfg, o.Mode); path != "" {
			if keyIn, keyErr = LoadOrCreateIdentityKey(path); keyErr == nil {
				keyStored = true
			}
		}
	}
	idKey, err := identityKey(keyIn)
	if err != nil {
		return nil, err
	}
	o.IdentityKey = nil // the pipeline's copy is idKey; Options is kept for reference only

	p := &Pipeline{
		o: o, cfg: cfg, mode: o.Mode, integrity: o.Integrity, idKey: idKey, keyStored: keyStored,
		forceHost:   o.Host.ID != "" || o.Host.Name != "",
		started:     o.Now(),
		minRank:     event.ClassRank(minClass),
		contextN:    min(max(cfg.Privacy.ContextEvents, 0), privacy.MaxContext),
		rate:        float64(cfg.Limits.ActivityPerSecond),
		burst:       float64(cfg.Limits.ActivityBurst),
		async:       o.Mode == ModeDaemon,
		disabled:    o.Disabled,
		bundleVer:   o.BundleVersion,
		sessions:    map[string]*list.Element{},
		accts:       map[string]*list.List{},
		excluded:    map[string][]string{},
		corr:        newCorrelator(),
		cov:         map[covKey]*covEntry{},
		procs:       map[string]*proc{},
		covPerUser:  map[string]int{},
		buckets:     map[string]*bucket{},
		mcpDefs:     map[mcpDefKey]string{},
		attrIdx:     map[string]map[string]struct{}{},
		attrExcl:    map[string]string{},
		pendingKeys: map[string]int{},
		streams:     map[string]*streamStat{},
		seq:         map[string]uint64{},
		lseq:        map[string]uint64{},
		surfaces:    map[event.Source]*surfaceStat{},
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
	if p.disabled == nil {
		p.disabled = defaultDisabled
	}
	if p.rate <= 0 {
		p.rate = 20
	}
	if p.burst <= 0 {
		p.burst = 200
	}
	p.qcap = o.QueueSize
	if p.qcap <= 0 {
		p.qcap = DefaultQueueSize
	}
	p.tickBudget = otelQueueWait
	p.flushEvery = roundFlushEvery
	p.writer = randomWriter(o.Mode)
	p.salt = make([]byte, 32)
	_, _ = rand.Read(p.salt)
	if len(cfg.Labels) > 0 {
		p.labels = make(map[string]string, len(cfg.Labels))
		for k, v := range cfg.Labels {
			p.labels[k] = v
		}
	}
	if len(cfg.Output.Streams) > 0 {
		p.streamsOK = map[string]bool{}
		for _, s := range cfg.Output.Streams {
			p.streamsOK[s] = true
		}
	}
	p.homes = newHomeCache(o.HomeOf)
	if pol.HomeOf == nil {
		pol.HomeOf = func(user string) string { return p.homes.home("", user, time.Now()) }
	}
	p.pol = pol

	if keyErr != nil {
		// A key file that cannot be trusted is never replaced: run with the
		// per-process key (identities hold for this run only) and report it.
		p.ctr.identityKeyErrors++
	}

	p.blPath = baselinePath(cfg, o.Mode)
	var blErr error
	p.bl, blErr = OpenBaseline(p.blPath, BaselineKeys, p.idKey)
	if blErr != nil {
		// A damaged baseline, or one keyed with another identity key, is a
		// cache: start empty and report it.
		p.ctr.baselineErrors++
	}

	var exErr error
	p.exclMem, exErr = openExcludedMemory(excludedPath(cfg, o.Mode), p.idKey, o.Now())
	if exErr != nil {
		// Unreadable, or written under another identity key: start with
		// what could be used and report it.
		p.ctr.excludedMemErrors++
	}
	// Sessions remembered only for exclusion rules the configuration no
	// longer has are monitored again.
	p.exclMem.prune(p.exclusionRules())

	p.ruleOpts = rules.Options{
		Now:          o.Now,
		SuppressFor:  cfg.Rules.SuppressFor.D(),
		Suppressions: sups,
		OS:           o.Host.OS,
		HostTags:     append([]string(nil), cfg.Tags...),
		Baseline:     p.bl,
	}
	if o.Mode == ModeHook {
		// One process per user: the acting user's home is the home.
		p.ruleOpts.Home = platform.CurrentUser().Home
	} else {
		// Nobody waits for an answer here, so the guard's budget (the
		// rules engine's default) does not apply: see BatchRuleDeadline.
		p.ruleOpts.Deadline = BatchRuleDeadline
	}
	p.installRules(set)

	if p.async {
		p.wg.Add(1)
		go p.worker()
	}
	return p, nil
}

func randomWriter(mode string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return mode + "-" + hex.EncodeToString(b[:])
}

// installRules builds a rules engine for s; called with pmu held (or before
// the pipeline is shared).
func (p *Pipeline) installRules(s *rules.Set) {
	p.set = s
	p.eng = rules.NewEngine(s, p.ruleOpts)
	p.rulesVer = s.Version()
	p.rulesHash = s.Hash()
}

// SetRules swaps the rule set (a bundle update) without a restart. The
// per-session rule state (flags, counters, written paths, secret
// fingerprints) of every live session is carried over to the new engine.
// bundleVersion "" keeps the current one. (Additive API.)
func (p *Pipeline) SetRules(s *rules.Set, bundleVersion string) error {
	if s == nil {
		return errors.New("engine: SetRules: nil set")
	}
	s, err := ruleSet(s, p.cfg.Rules.Disable)
	if err != nil {
		return err
	}
	p.pmu.Lock()
	defer p.pmu.Unlock()
	old := p.eng
	p.installRules(s)
	if bundleVersion != "" {
		p.bundleVer = bundleVersion
	}
	for k := range p.sessions {
		if b, ok := old.ExportSession(k); ok {
			if err := p.eng.ImportSession(k, b); err != nil {
				p.ctr.errors++
			}
		}
	}
	return nil
}

// Ingest hands events to the pipeline. It is safe for concurrent use. In
// daemon mode it only appends to a bounded queue and returns; when the queue
// is full the events are dropped and counted (ingest.queue_dropped), never
// silently, and so are records of the OTLP receiver while the queue holds
// its byte budget of such input (ingest.bytes_dropped, maxQueueBytes).
// While the kill switch is on, input is dropped and counted
// (ingest.disabled_dropped).
func (p *Pipeline) Ingest(evs ...*event.Event) {
	n := uint64(len(evs))
	if n == 0 {
		return
	}
	p.ingested.Add(n)
	if p.closed.Load() {
		p.closedDropped.Add(n)
		return
	}
	if p.disabledNow(false) {
		p.disabledDropped.Add(n)
		return
	}
	if !p.async {
		p.pmu.Lock()
		defer p.pmu.Unlock()
		if p.closed.Load() {
			// Close ran while this call waited for the lock.
			p.closedDropped.Add(n)
			return
		}
		now := p.o.Now()
		for _, ev := range evs {
			p.processSafe(ev, now)
		}
		p.flushWrites()
		return
	}
	// The arrival time travels with the record: the hold for a hook
	// counterpart and the session clocks count from when the record
	// reached the pipeline, not from when the worker got to it.
	at := p.o.Now()
	sizes := recordSizes(evs)
	p.qmu.Lock()
	if p.qclosed {
		// Close has drained the queue for the last time: this call passed
		// the closed check before Close started and must still be counted.
		p.qmu.Unlock()
		p.closedDropped.Add(n)
		return
	}
	in := time.Now()
	room := p.qcap - len(p.queue)
	var heavy uint64
	for i, ev := range evs {
		if room <= 0 {
			p.queueDropped.Add(uint64(len(evs) - i))
			break
		}
		if ev != nil && ev.Source == event.SourceOTel && p.ubytes.Load() >= maxQueueBytes {
			// Any local account can post these, each as large as the
			// receiver's body cap: past the budget they would hold the
			// daemon's memory, however few places the queue has left.
			heavy++
			continue
		}
		p.ubytes.Add(int64(sizes[i]))
		p.qseq++
		p.queue = append(p.queue, queued{ev: ev, at: at, in: in, seq: p.qseq, size: sizes[i]})
		room--
	}
	p.qmu.Unlock()
	if heavy > 0 {
		p.bytesDropped.Add(heavy)
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// disabledNow reads the kill switch, cached for a second on the ingest path
// (fresh=false) so a hot Ingest does not stat a file per call.
func (p *Pipeline) disabledNow(fresh bool) bool {
	now := time.Now().UnixNano()
	if !fresh && now-p.disAt.Load() < int64(disabledTTL) {
		return p.disVal.Load()
	}
	v := p.disabled()
	p.disVal.Store(v)
	p.disAt.Store(now)
	return v
}

func (p *Pipeline) worker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.done:
			return
		case <-p.wake:
		}
		// pmu is taken before the queue is swapped, so a Tick that holds
		// pmu has seen every event queued before it started.
		p.pmu.Lock()
		disabled := p.disabledNow(true)
		if disabled {
			// Pulled after these records were queued: they are dropped and
			// counted like any input that arrives while the switch is on.
			p.dropQueued()
		} else {
			// One batch per round, however fast records keep arriving:
			// what came in meanwhile waits for the next round, after this
			// round's output is written and a Tick waiting for pmu has run.
			// The queue's wake-up for those records is still pending.
			p.drainLocked()
		}
		p.flushWrites()
		if !disabled {
			// The state database gets a record in the round that wrote it
			// to the outbox. Waiting for the next Tick would leave a
			// window in which the process can die (out of memory, power)
			// with the finding shipped and nothing in the table Fleet
			// reads; the collectors do not replay it at the next start.
			// Not while the switch is on: the store is left alone then.
			p.applyState()
			// A newly excluded session is remembered in the same round,
			// for the same reason.
			p.saveExcluded(p.o.Now(), false)
		}
		p.written.Store(p.taken)
		p.pmu.Unlock()
	}
}

// dropQueued discards the queue and counts it (kill switch); pmu must be
// held.
func (p *Pipeline) dropQueued() {
	p.qmu.Lock()
	n := len(p.queue)
	for i := range p.queue {
		p.unqueue(&p.queue[i])
	}
	p.queue = nil
	p.qwait = 0
	p.taken = p.qseq
	p.qmu.Unlock()
	p.disabledDropped.Add(uint64(n))
}

// drainLocked processes what is queued when it is called, one batch of at
// most the queue's size; pmu must be held. It does not come back for what
// arrives meanwhile: a source that hands records over faster than they are
// processed would otherwise keep the round from ever ending, and nothing
// would be written, no Tick would run and the memory the round buffers
// would grow for as long as the flood lasts. A batch that takes longer
// than flushEvery has its output written as it goes (flushRound).
func (p *Pipeline) drainLocked() {
	p.qmu.Lock()
	batch := p.queue
	p.queue = nil
	p.qwait = 0
	p.taken = p.qseq
	p.qmu.Unlock()
	last := time.Now()
	for i := range batch {
		q := &batch[i]
		if q.stale() || (!q.wait && p.overrun(q.ev)) {
			p.ctr.staleDropped++
		} else {
			p.processSafe(q.ev, q.at)
		}
		// Its bytes leave the budget once it is processed, and the batch
		// lets it go: what it still holds is counted where it is kept
		// (held, pending, context ring).
		p.unqueue(q)
		*q = queued{}
		if i+1 < len(batch) && time.Since(last) >= p.flushEvery {
			p.flushRound()
			last = time.Now()
		}
	}
}

// flushRound writes what the round has produced so far, and the state
// records that go with it, as the end of a round does. What the collectors
// learn through Processed still moves only when the round ends.
func (p *Pipeline) flushRound() {
	p.flushWrites()
	p.applyState()
	p.saveExcluded(p.o.Now(), false)
}

// unqueue releases what q held from its lane's byte budget.
func (p *Pipeline) unqueue(q *queued) {
	if q.wait {
		p.wbytes.Add(-int64(q.size))
	} else {
		p.ubytes.Add(-int64(q.size))
	}
}

// recordSizes is queuedSize of every record of evs, computed before the
// queue's lock is taken.
func recordSizes(evs []*event.Event) []int {
	sizes := make([]int, len(evs))
	for i, ev := range evs {
		sizes[i] = queuedSize(ev)
	}
	return sizes
}

// otelQueueWait is how long a record of the OTLP receiver may wait in the
// queue before the worker drops it unprocessed (ingest.stale_dropped). Any
// local process can post records there, as many and as costly to process
// as it likes; without this bound a flood of such records, each a few
// milliseconds of rule work, keeps every batch busy for minutes, and the
// hook records queued behind them wait as long. Records of the other
// sources are always processed: the daemon itself bounds how many it makes.
const otelQueueWait = 5 * time.Second

// roundFlushEvery is how long a round processes records before it writes
// the output of those it has processed so far, as at the end of a round.
// Under a flood of costly OTLP records a round runs until they go stale
// (otelQueueWait), and a finding would otherwise wait for every record
// queued after it in the same round.
const roundFlushEvery = time.Second

// queued is one record waiting for the daemon worker.
type queued struct {
	ev   *event.Event
	at   time.Time // arrival, on the pipeline's clock (Options.Now)
	in   time.Time // arrival, on the real clock (otelQueueWait)
	seq  uint64    // hand-off number, increasing in queue order (Processed)
	size int       // queuedSize, counted in its lane until processed (maxQueueBytes)
	wait bool      // from a collector that waits (IngestWait, IngestNow)
}

// stale reports whether q is a record of the OTLP receiver that has waited
// longer than otelQueueWait.
func (q *queued) stale() bool {
	return !q.wait && q.ev != nil && q.ev.Source == event.SourceOTel && time.Since(q.in) > otelQueueWait
}

// Tick runs the timers: it first processes what is queued when it starts
// (what arrives meanwhile is the worker's), then
// releases transcript and OTel tool events whose hook never came, checks
// sessions for hook bypass, emits rolling and idle session summaries, writes
// the heartbeat when it is due (config heartbeat, default 5 min; the first
// Tick always writes one) and applies the batched state changes. While the
// kill switch is on it writes only a heartbeat whose status is disabled.
func (p *Pipeline) Tick(now time.Time) {
	p.pmu.Lock()
	defer p.pmu.Unlock()
	if p.closed.Load() {
		return
	}
	p.tickLocked(now, false)
}

func (p *Pipeline) tickLocked(now time.Time, closing bool) {
	defer func() {
		if r := recover(); r != nil {
			p.ctr.panics++
			p.ctr.errors++
		}
	}()
	disabled := p.disabledNow(true)
	if disabled {
		// Collectors idle: queued input is dropped and counted like any
		// input that arrives while the switch is on.
		p.dropQueued()
		if closing {
			// Held and waiting records and session rollups end with the
			// process.
			n := len(p.pending)
			for _, h := range p.corr.held {
				if !h.done {
					n++
				}
			}
			p.disabledDropped.Add(uint64(n))
		}
		if p.heartbeatDue(now) || closing {
			p.heartbeat(now, true)
		}
		p.flushWrites()
		p.written.Store(p.taken)
		return
	}
	p.evaluateDue(now, closing)
	p.checkBypass(now)
	p.pruneProcs(now)
	p.sweepSessions(now, closing)
	p.corr.expire(now)
	if p.heartbeatDue(now) || closing {
		p.heartbeat(now, false)
	}
	p.flushWrites()
	p.flushState(now)
	p.saveExcluded(now, closing)
	if p.bl.Dirty() && p.blPath != "" && (closing || now.Sub(p.lastBLSave) >= baselineSaveGap) {
		if err := p.bl.Save(); err != nil {
			p.ctr.baselineErrors++
		}
		p.lastBLSave = now
	}
	p.written.Store(p.taken)
}

// evaluateDue processes the queue, then the records whose wait for an
// account or for their twin has ended, spending at most tickBudget on
// those of the OTLP receiver (overrun).
func (p *Pipeline) evaluateDue(now time.Time, closing bool) {
	p.tickBy = time.Now().Add(p.tickBudget)
	defer func() { p.tickBy = time.Time{} }()
	p.drainLocked()
	p.releasePending(now, closing)
	p.adoptPending(now)
	p.releaseHeld(now, closing)
}

func (p *Pipeline) heartbeatDue(now time.Time) bool {
	every := p.cfg.Heartbeat.D()
	if every <= 0 {
		every = 5 * time.Minute
	}
	return p.lastHeartbeat.IsZero() || now.Sub(p.lastHeartbeat) >= every
}

// Coverage returns the per-agent, per-account visibility statement.
func (p *Pipeline) Coverage() []event.Coverage {
	p.pmu.Lock()
	defer p.pmu.Unlock()
	return p.coverage(p.o.Now())
}

// Stats returns the pipeline's counters since start (the totals that go into
// heartbeats). (Additive API, for tests and `hawkbell doctor`.)
func (p *Pipeline) Stats() map[string]uint64 {
	p.pmu.Lock()
	defer p.pmu.Unlock()
	return p.totals()
}

// Writer returns this process's writer id (Event.Writer of shipped records).
func (p *Pipeline) Writer() string { return p.writer }

// Close stops the worker, processes what is queued, releases held events,
// emits session summaries (Final only outside daemon mode: a daemon restart
// does not end anyone's session) and a last heartbeat, flushes the sinks
// and the state batch, and saves the baseline. Sinks and the state store
// stay open: they belong to the caller. Close is idempotent.
func (p *Pipeline) Close() error {
	p.once.Do(func() {
		p.closed.Store(true)
		p.qmu.Lock()
		p.qclosed = true
		p.qmu.Unlock()
		close(p.done)
		p.wg.Wait()
		p.pmu.Lock()
		defer p.pmu.Unlock()
		p.tickLocked(p.o.Now(), true)
		var errs []error
		if err := p.o.Outbox.Flush(); err != nil {
			errs = append(errs, fmt.Errorf("outbox flush: %w", err))
		}
		if p.o.Local != nil {
			if err := p.o.Local.Flush(); err != nil {
				errs = append(errs, fmt.Errorf("local flush: %w", err))
			}
		}
		if p.blPath != "" && p.bl.Dirty() {
			if err := p.bl.Save(); err != nil {
				errs = append(errs, fmt.Errorf("baseline: %w", err))
			}
		}
		// Also when the kill switch came on after a session was excluded:
		// the last Tick wrote nothing then.
		p.saveExcluded(p.o.Now(), true)
		p.closeErr = errors.Join(errs...)
	})
	return p.closeErr
}
