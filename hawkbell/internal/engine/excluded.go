package engine

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// excludedMemory is what the daemon keeps on disk about the sessions it
// excluded (privacy.exclude). The pipeline remembers an excluded session so
// that its later records are dropped even when they carry nothing an
// exclusion matches on: the session changed directory, a hook payload has
// no directory, telemetry has no account. Kept in memory only, that
// knowledge ended with the process, and a restart in the middle of an
// excluded session shipped the rest of it.
//
// The file holds nothing of a session. An entry is an HMAC-SHA256 (first 12
// bytes, hex) under the pipeline's identity key of the session key, or of
// the key telemetry records are matched to a session by, and the hour the
// session was last seen: no session id, path, repository or account, and no
// digest a reader can recompute from a guess without the key. The header
// carries a keyed fingerprint of the key, so a file written under another
// key is recognised and replaced. Only what the pipeline itself excluded is
// written; nothing an account can write is read.
//
// An entry also carries tags, keyed digests as well: for each exclusion
// rule that matched the session, a digest of the rule (its class and
// pattern), and for the key telemetry is matched by, a digest of that key
// with the account whose record was excluded. When the daemon starts, an
// entry whose rules are all gone from the configuration is dropped:
// withdrawing an exclusion brings back the sessions only it excluded. (An
// entry without rule tags, written by an earlier version, is kept until it
// expires.) The account tag lets telemetry the receiver saw another account
// post into that account's own live session through (attribution.go).
//
// The file is a header line ("hawkbell-excluded 2 <key fingerprint>"), then
// one "<digest> <unix seconds>[ <tag>,...]" line per entry; a file of
// version 1 (no tags) is read as well. It is replaced atomically
// (temporary file and rename), opened without following symbolic links and
// read with a size cap. An entry is dropped ExcludedKeep after the session
// was last seen; when the file is full the entries seen longest ago go
// first, an eighth of the file at a time. A file that cannot be read is reported (excluded.memory_errors)
// and started afresh: sessions excluded before the restart are then
// recognised again only by a record that matches an exclusion itself.
type excludedMemory struct {
	path     string
	key      []byte
	keyID    string
	items    map[string]*exclEntry // by digest
	dirty    bool
	lastSave time.Time
}

// exclEntry is one remembered key.
type exclEntry struct {
	seen int64    // hour last seen, unix seconds
	tags []string // rule ("r...") and account ("u...") tags
}

const (
	// ExcludedFile is the file name of the daemon's memory of excluded
	// sessions under the checkpoint directory.
	ExcludedFile = "excluded-sessions"
	// ExcludedKeep is how long an excluded session is remembered after
	// its last record.
	ExcludedKeep = 30 * 24 * time.Hour

	excludedMagic   = "hawkbell-excluded "
	excludedVersion = "2"
	excludedKeyHex  = 24 // 12 bytes of HMAC, hex
	// maxEntryTags bounds the tags of one entry; past it the oldest go.
	maxEntryTags = 8
	excludedTag  = 1 + excludedKeyHex // a class letter and a digest
	// maxExcludedKept bounds the file: a session takes two entries (its
	// key, and the key its telemetry is matched by).
	maxExcludedKept = 2 * maxExcluded
	// maxExcludedLine is the longest line the file can hold: a digest, a
	// space, a decimal int64 and the tags.
	maxExcludedLine = excludedKeyHex + 1 + 20 + 1 + maxEntryTags*(excludedTag+1)
	// excludedSaveGap spaces the writes of the file, so that an account
	// opening excluded sessions in a loop costs one small write every few
	// seconds.
	excludedSaveGap = 5 * time.Second

	// Domains of the HMACs under the identity key.
	domExcludedSession = "hawkbell/engine/excluded/v1/session"
	domExcludedAttr    = "hawkbell/engine/excluded/v1/telemetry"
	domExcludedKeyID   = "hawkbell/engine/excluded/v1/key-id"
	domExcludedRule    = "hawkbell/engine/excluded/v1/rule"
	domExcludedBy      = "hawkbell/engine/excluded/v1/telemetry-account"
)

// errExcludedStale reports a file written in another format or under
// another identity key: nothing in it can be used.
var errExcludedStale = errors.New("discarded")

// excludedPath is where the daemon keeps its memory of excluded sessions;
// "" outside daemon mode (a one-shot run sees a session once).
func excludedPath(cfg *config.Config, mode string) string {
	if mode != ModeDaemon || cfg.DataDir == "" {
		return ""
	}
	return filepath.Join(cfg.CheckDir(), ExcludedFile)
}

// openExcludedMemory loads the memory at path ("" keeps none). It always
// returns a usable value; the error reports a file that was unreadable or
// only partly usable.
func openExcludedMemory(path string, key []byte, now time.Time) (*excludedMemory, error) {
	m := &excludedMemory{path: path, key: bytes.Clone(key), items: map[string]*exclEntry{}}
	m.keyID = hex.EncodeToString(m.mac(domExcludedKeyID, "")[:8])
	if path == "" {
		return m, nil
	}
	err := m.load(now)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		// What is on disk is not what a save would write: replace it.
		m.dirty = true
	}
	return m, err
}

func (m *excludedMemory) mac(domain, s string) []byte {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write([]byte(s))
	return h.Sum(nil)
}

func (m *excludedMemory) digest(domain, key string) string {
	return hex.EncodeToString(m.mac(domain, key)[:excludedKeyHex/2])
}

func (m *excludedMemory) header() string { return excludedMagic + excludedVersion + " " + m.keyID }

// ruleTag is the tag of an exclusion rule: its class (paths, repos,
// users) and pattern, keyed.
func (m *excludedMemory) ruleTag(class, pattern string) string {
	return "r" + m.digest(domExcludedRule, class+"\x00"+pattern)
}

// byTag is the tag of the account whose excluded record noted the
// telemetry key attrKey.
func (m *excludedMemory) byTag(attrKey, uid string) string {
	if uid == "" {
		return ""
	}
	return "u" + m.digest(domExcludedBy, attrKey+"\x00"+uid)
}

// entry returns the entry of key, if it was noted and not forgotten since.
func (m *excludedMemory) entry(domain, key string, now time.Time) *exclEntry {
	if m == nil || len(m.items) == 0 || key == "" {
		return nil
	}
	d := m.digest(domain, key)
	e, ok := m.items[d]
	if !ok {
		return nil
	}
	if e.seen < forgetBefore(now) {
		delete(m.items, d)
		m.dirty = true
		return nil
	}
	return e
}

// has reports whether key was noted and not forgotten since.
func (m *excludedMemory) has(domain, key string, now time.Time) bool {
	return m.entry(domain, key, now) != nil
}

// hasTag reports whether key was noted with tag.
func (m *excludedMemory) hasTag(domain, key, tag string, now time.Time) bool {
	e := m.entry(domain, key, now)
	return e != nil && tag != "" && slices.Contains(e.tags, tag)
}

// prune drops the entries noted only for exclusion rules that are no
// longer configured (configured holds the tags of those that are). An
// entry without rule tags is kept.
func (m *excludedMemory) prune(configured map[string]bool) {
	for d, e := range m.items {
		rules, live := 0, 0
		for _, t := range e.tags {
			if t[0] == 'r' {
				rules++
				if configured[t] {
					live++
				}
			}
		}
		if rules > 0 && live == 0 {
			delete(m.items, d)
			m.dirty = true
		}
	}
}

// forgetBefore is the last-seen time below which an entry is forgotten.
func forgetBefore(now time.Time) int64 { return now.Unix() - int64(ExcludedKeep/time.Second) }

// note records that key belongs to an excluded session seen at now, with
// tags (rule and account tags; "" is skipped).
func (m *excludedMemory) note(domain, key string, now time.Time, tags ...string) {
	if m == nil || m.path == "" || key == "" {
		return
	}
	hour := now.Truncate(time.Hour).Unix()
	d := m.digest(domain, key)
	e, ok := m.items[d]
	if !ok {
		if len(m.items) >= maxExcludedKept {
			// An eighth at a time: finding the oldest means sorting, which
			// a stream of new sessions must not pay for once per session.
			m.evict(len(m.items) - maxExcludedKept + maxExcludedKept/8)
		}
		e = &exclEntry{}
		m.items[d] = e
		m.dirty = true
	}
	if e.seen < hour {
		e.seen = hour
		m.dirty = true
	}
	for _, t := range tags {
		if t == "" || slices.Contains(e.tags, t) {
			continue
		}
		if len(e.tags) >= maxEntryTags {
			// The oldest tag of the same class goes: accounts naming the
			// key must not push out the rule tags, which would keep the
			// entry after its rules are withdrawn.
			i := slices.IndexFunc(e.tags, func(o string) bool { return o[0] == t[0] })
			e.tags = slices.Delete(e.tags, max(i, 0), max(i, 0)+1)
		}
		e.tags = append(e.tags, t)
		m.dirty = true
	}
}

// evict drops the n entries seen longest ago.
func (m *excludedMemory) evict(n int) {
	for _, d := range m.sorted() {
		if n <= 0 {
			return
		}
		delete(m.items, d)
		n--
	}
}

// sorted returns the digests, the one seen longest ago first.
func (m *excludedMemory) sorted() []string {
	ds := make([]string, 0, len(m.items))
	for d := range m.items {
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool {
		if a, b := m.items[ds[i]].seen, m.items[ds[j]].seen; a != b {
			return a < b
		}
		return ds[i] < ds[j]
	})
	return ds
}

func (m *excludedMemory) load(now time.Time) error {
	f, err := platform.OpenNoFollow(m.path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("excluded sessions %s: not a regular file", m.path)
	}
	limit := int64(maxExcludedKept)*(maxExcludedLine+1) + 128
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("excluded sessions %s: larger than %d bytes", m.path, limit)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, maxExcludedLine+1), maxExcludedLine+1)
	// Version 1 had no tags; its entries are read as entries without.
	if !sc.Scan() || sc.Text() != m.header() && sc.Text() != excludedMagic+"1 "+m.keyID {
		return fmt.Errorf("excluded sessions %s: another format or identity key: %w", m.path, errExcludedStale)
	}
	bad := 0
	nowSec := now.Unix()
	for sc.Scan() {
		d, rest, ok := strings.Cut(sc.Text(), " ")
		sec, tagList, hasTags := strings.Cut(rest, " ")
		seen, perr := strconv.ParseInt(sec, 10, 64)
		var tags []string
		if hasTags {
			tags = strings.Split(tagList, ",")
		}
		if !ok || !storedKey(d) || perr != nil || len(tags) > maxEntryTags || !validTags(tags) {
			bad++
			continue
		}
		if seen < forgetBefore(now) {
			m.dirty = true // forgotten: the next save drops it from the file
			continue
		}
		if seen > nowSec {
			// The clock was ahead when this was written: an entry must
			// not outlive the others for it.
			seen = now.Truncate(time.Hour).Unix()
			m.dirty = true
		}
		if old, dup := m.items[d]; !dup || seen > old.seen {
			m.items[d] = &exclEntry{seen: seen, tags: tags}
		}
	}
	if n := len(m.items) - maxExcludedKept; n > 0 {
		m.evict(n)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("excluded sessions %s: %w", m.path, err)
	}
	if bad > 0 {
		return fmt.Errorf("excluded sessions %s: %d malformed lines skipped", m.path, bad)
	}
	return nil
}

// save writes the memory to its file, without the entries whose time has
// passed.
func (m *excludedMemory) save(now time.Time) error {
	if m == nil || m.path == "" {
		return nil
	}
	for d, e := range m.items {
		if e.seen < forgetBefore(now) {
			delete(m.items, d)
		}
	}
	var buf bytes.Buffer
	buf.Grow(len(m.items)*(maxExcludedLine+1) + 64)
	buf.WriteString(m.header())
	buf.WriteByte('\n')
	for _, d := range m.sorted() {
		e := m.items[d]
		buf.WriteString(d)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatInt(e.seen, 10))
		if len(e.tags) > 0 {
			buf.WriteByte(' ')
			buf.WriteString(strings.Join(e.tags, ","))
		}
		buf.WriteByte('\n')
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, "."+filepath.Base(m.path)+".tmp-"+hex.EncodeToString(rnd[:]))
	// O_EXCL never follows a planted link at the temporary name, and the
	// rename replaces a link at the final name instead of writing through
	// it.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(buf.Bytes())
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, m.path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(dir)
	m.dirty = false
	return nil
}

// validTags reports whether every tag is a class letter and a digest.
func validTags(tags []string) bool {
	for _, t := range tags {
		if len(t) != excludedTag || t[0] != 'r' && t[0] != 'u' || !storedKey(t[1:]) {
			return false
		}
	}
	return true
}

// rememberExcluded notes the session of an excluded record in the daemon's
// file: skey is its session key, attrKey the key its telemetry is matched
// by, uid the record's account and rules the tags of the exclusion rules it
// matched (none for a record excluded because its session was). pmu is
// held.
func (p *Pipeline) rememberExcluded(skey, attrKey, uid string, rules []string, now time.Time) {
	p.exclMem.note(domExcludedSession, skey, now, rules...)
	p.exclMem.note(domExcludedAttr, attrKey, now, append(rules[:len(rules):len(rules)], p.exclMem.byTag(attrKey, uid))...)
}

// exclRule is one configured exclusion rule, as a policy that has only it.
type exclRule struct {
	tag string
	pol *privacy.Policy
}

// exclusionRules splits the policy's exclusions into one policy per rule,
// so that the rules an excluded record matched can be named, and returns
// the configured rule tags.
func (p *Pipeline) exclusionRules() map[string]bool {
	configured := map[string]bool{}
	if p.pol == nil || p.exclMem == nil {
		return configured
	}
	ex := p.pol.Exclude
	add := func(class string, pats []string, mk func(string) privacy.Exclusions) {
		for _, pat := range pats {
			c := *p.pol
			c.Exclude = mk(pat)
			tag := p.exclMem.ruleTag(class, pat)
			configured[tag] = true
			p.exclRules = append(p.exclRules, exclRule{tag: tag, pol: &c})
		}
	}
	add("paths", ex.Paths, func(s string) privacy.Exclusions { return privacy.Exclusions{Paths: []string{s}} })
	add("repos", ex.Repos, func(s string) privacy.Exclusions { return privacy.Exclusions{Repos: []string{s}} })
	add("users", ex.Users, func(s string) privacy.Exclusions { return privacy.Exclusions{Users: []string{s}} })
	return configured
}

// matchedRules returns the tags of the exclusion rules ev matches. Only
// asked for a record the whole policy excluded, which is rare.
func (p *Pipeline) matchedRules(ev *event.Event) []string {
	var out []string
	for _, r := range p.exclRules {
		if r.pol.Excluded(ev) {
			out = append(out, r.tag)
			if len(out) == maxEntryTags/2 {
				break
			}
		}
	}
	return out
}

// saveExcluded writes the daemon's memory of excluded sessions when it
// changed; force ignores the gap between writes (shutdown). pmu is held.
func (p *Pipeline) saveExcluded(now time.Time, force bool) {
	m := p.exclMem
	if m == nil || m.path == "" || !m.dirty {
		return
	}
	if since := now.Sub(m.lastSave); !force && !m.lastSave.IsZero() && since >= 0 && since < excludedSaveGap {
		return
	}
	m.lastSave = now
	if err := m.save(now); err != nil {
		p.ctr.excludedMemErrors++
	}
}
