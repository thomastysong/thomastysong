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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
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
// The file is a header line ("hawkbell-excluded 1 <key fingerprint>"), then
// one "<digest> <unix seconds>" line per entry. It is replaced atomically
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
	items    map[string]int64 // digest -> hour last seen, unix seconds
	dirty    bool
	lastSave time.Time
}

const (
	// ExcludedFile is the file name of the daemon's memory of excluded
	// sessions under the checkpoint directory.
	ExcludedFile = "excluded-sessions"
	// ExcludedKeep is how long an excluded session is remembered after
	// its last record.
	ExcludedKeep = 30 * 24 * time.Hour

	excludedMagic   = "hawkbell-excluded "
	excludedVersion = "1"
	excludedKeyHex  = 24 // 12 bytes of HMAC, hex
	// maxExcludedKept bounds the file: a session takes two entries (its
	// key, and the key its telemetry is matched by).
	maxExcludedKept = 2 * maxExcluded
	// maxExcludedLine is the longest line the file can hold: a digest, a
	// space and a decimal int64.
	maxExcludedLine = excludedKeyHex + 1 + 20
	// excludedSaveGap spaces the writes of the file, so that an account
	// opening excluded sessions in a loop costs one small write every few
	// seconds.
	excludedSaveGap = 5 * time.Second

	// Domains of the HMACs under the identity key.
	domExcludedSession = "hawkbell/engine/excluded/v1/session"
	domExcludedAttr    = "hawkbell/engine/excluded/v1/telemetry"
	domExcludedKeyID   = "hawkbell/engine/excluded/v1/key-id"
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
	m := &excludedMemory{path: path, key: bytes.Clone(key), items: map[string]int64{}}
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

// has reports whether key was noted and not forgotten since.
func (m *excludedMemory) has(domain, key string, now time.Time) bool {
	if m == nil || len(m.items) == 0 || key == "" {
		return false
	}
	d := m.digest(domain, key)
	seen, ok := m.items[d]
	if !ok {
		return false
	}
	if seen < forgetBefore(now) {
		delete(m.items, d)
		m.dirty = true
		return false
	}
	return true
}

// forgetBefore is the last-seen time below which an entry is forgotten.
func forgetBefore(now time.Time) int64 { return now.Unix() - int64(ExcludedKeep/time.Second) }

// note records that key belongs to an excluded session seen at now.
func (m *excludedMemory) note(domain, key string, now time.Time) {
	if m == nil || m.path == "" || key == "" {
		return
	}
	hour := now.Truncate(time.Hour).Unix()
	d := m.digest(domain, key)
	if seen, ok := m.items[d]; ok {
		if seen < hour {
			m.items[d] = hour
			m.dirty = true
		}
		return
	}
	if len(m.items) >= maxExcludedKept {
		// An eighth at a time: finding the oldest means sorting, which a
		// stream of new sessions must not pay for once per session.
		m.evict(len(m.items) - maxExcludedKept + maxExcludedKept/8)
	}
	m.items[d] = hour
	m.dirty = true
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
		if a, b := m.items[ds[i]], m.items[ds[j]]; a != b {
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
	sc.Buffer(make([]byte, 0, 128), 128)
	if !sc.Scan() || sc.Text() != m.header() {
		return fmt.Errorf("excluded sessions %s: another format or identity key: %w", m.path, errExcludedStale)
	}
	bad := 0
	nowSec := now.Unix()
	for sc.Scan() {
		d, sec, ok := strings.Cut(sc.Text(), " ")
		seen, perr := strconv.ParseInt(sec, 10, 64)
		if !ok || !storedKey(d) || perr != nil {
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
		if old, dup := m.items[d]; !dup || seen > old {
			m.items[d] = seen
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
	for d, seen := range m.items {
		if seen < forgetBefore(now) {
			delete(m.items, d)
		}
	}
	var buf bytes.Buffer
	buf.Grow(len(m.items)*(maxExcludedLine+1) + 64)
	buf.WriteString(m.header())
	buf.WriteByte('\n')
	for _, d := range m.sorted() {
		buf.WriteString(d)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatInt(m.items[d], 10))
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

// rememberExcluded notes the session of an excluded record in the daemon's
// file: skey is its session key, attrKey the key its telemetry is matched
// by. pmu is held.
func (p *Pipeline) rememberExcluded(skey, attrKey string, now time.Time) {
	p.exclMem.note(domExcludedSession, skey, now)
	p.exclMem.note(domExcludedAttr, attrKey, now)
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
