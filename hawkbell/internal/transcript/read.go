package transcript

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
)

const (
	readChunk = 256 << 10
	// tailLen is how many bytes before the checkpoint are fingerprinted to
	// notice a log rewritten in place.
	tailLen = 256
	// maxDocument bounds a file read as one JSON document.
	maxDocument = 64 << 20
	// maxArchive bounds the decompressed size of one archive, so a small
	// hostile .zst cannot expand without limit. A Tailer reads an archive
	// within its byte budget per poll, so the bound is on how many polls
	// one archive can take up, not on the work of a single poll; rollouts
	// of real sessions stay far below it.
	maxArchive = 512 << 20
	// zstdWindow bounds decoder memory; real rollouts use small windows.
	zstdWindow = 128 << 20
)

// readResult describes one incremental read.
type readResult struct {
	offset   int64 // first byte not consumed
	skipping bool  // inside an oversize line whose LF has not arrived yet
	oversize uint64
	more     bool // stopped on the byte budget with complete lines left
}

// readLines feeds every complete (LF-terminated) line in [start, size) to
// fn. It never reads past size, the length observed when the file was
// opened, and never passes on an unterminated final line: the writer may be
// halfway through it. A line longer than maxLine is skipped without being
// buffered; skipping carries that state across calls when the oversize line
// is itself still being written.
func readLines(f *os.File, start, size int64, maxLine int, skipping bool, budget *int64, stop func() bool, fn func(line []byte)) (readResult, error) {
	res := readResult{offset: start, skipping: skipping}
	buf := make([]byte, 0, readChunk)
	pos := start
	for pos < size {
		// The byte budget is only honoured between lines: stopping in the
		// middle of one would re-read it from its start on every poll and,
		// with a budget smaller than the line, never get past it.
		if stop() || (*budget <= 0 && len(buf) == 0) {
			res.more = true
			break
		}
		// Make room: grow up to one maximal line plus its LF.
		if len(buf) == cap(buf) {
			if cap(buf) > maxLine {
				// A whole buffer without an LF: the line is oversize.
				// Drop what is held and discard up to the next LF.
				buf = buf[:0]
				res.skipping = true
				res.offset = pos
			} else {
				n := 2 * cap(buf)
				if n > maxLine+1 {
					n = maxLine + 1
				}
				nb := make([]byte, len(buf), n)
				copy(nb, buf)
				buf = nb
			}
		}
		want := cap(buf) - len(buf)
		if rem := size - pos; int64(want) > rem {
			want = int(rem)
		}
		n, err := f.ReadAt(buf[len(buf):len(buf)+want], pos)
		if n == 0 {
			if err == io.EOF || err == nil {
				break // the file shrank under us; the next poll will notice
			}
			return res, err
		}
		chunk := buf[len(buf) : len(buf)+n]
		buf = buf[:len(buf)+n]
		pos += int64(n)
		*budget -= int64(n)

		if res.skipping {
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				buf = buf[:0]
				res.offset = pos
				continue
			}
			// The oversize line ends here; keep what follows it.
			res.oversize++
			res.skipping = false
			rest := chunk[i+1:]
			res.offset = pos - int64(len(rest))
			buf = append(buf[:0], rest...)
		}
		// Hand over every complete line in the buffer.
		consumed := 0
		for {
			i := bytes.IndexByte(buf[consumed:], '\n')
			if i < 0 {
				break
			}
			line := buf[consumed : consumed+i]
			consumed += i + 1
			res.offset += int64(i + 1)
			if len(line) > maxLine {
				res.oversize++
				continue
			}
			fn(line)
		}
		if consumed > 0 {
			buf = append(buf[:0], buf[consumed:]...)
		}
		if err != nil && err != io.EOF {
			return res, err
		}
		if *budget <= 0 && consumed > 0 {
			res.more = pos < size
			break
		}
	}
	return res, nil
}

// tailPrint fingerprints the bytes just before offset, so a log that was
// truncated, replaced or rewritten in place is recognised before reading on
// from a stale offset.
//
// It is an unkeyed digest on purpose. It must verify against a checkpoint
// an earlier run wrote: under a per-process key every file would look
// replaced after a restart and be read again from the start. It is safe
// unkeyed because it never leaves the checkpoint store (it is not part of
// any event), the store is written 0600 in a 0700 directory, and whoever
// can read the store can read the log it fingerprints, so it confirms
// nothing they could not read directly. It is 8 bytes of SHA-256 over the
// last tailLen bytes before the checkpoint.
func tailPrint(f *os.File, offset int64) string {
	if offset <= 0 {
		return ""
	}
	n := int64(tailLen)
	if offset < n {
		n = offset
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(io.NewSectionReader(f, offset-n, n), b); err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// lastByte returns the byte before offset.
func lastByte(f *os.File, offset int64) (byte, bool) {
	if offset <= 0 {
		return 0, false
	}
	var b [1]byte
	if _, err := f.ReadAt(b[:], offset-1); err != nil {
		return 0, false
	}
	return b[0], true
}

var errTooLarge = errors.New("file exceeds the size bound for its format")

// newZstdReader returns a streaming decoder with bounded memory.
func newZstdReader(f *os.File) (*zstd.Decoder, error) {
	return zstd.NewReader(f,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstdWindow),
		zstd.WithDecoderLowmem(true))
}

// readZstdLines decompresses a whole archive and feeds its complete lines to
// fn, with the same line rules as readLines.
func readZstdLines(f *os.File, maxLine int, stop func() bool, fn func(line []byte)) (oversize uint64, err error) {
	dec, err := newZstdReader(f)
	if err != nil {
		return 0, err
	}
	defer dec.Close()
	sc := newLineScanner(dec, maxLine)
	err = sc.scan(nil, maxArchive, stop, fn)
	return sc.oversize, err
}

// lineScanner splits a stream into LF-terminated lines, skipping oversize
// ones without buffering them and ignoring an unterminated tail. It keeps
// its place between calls of scan, so a caller can stop reading when its
// budget is spent and go on later.
type lineScanner struct {
	br       *bufio.Reader
	maxLine  int
	line     []byte // the part of the current line read so far
	dropping bool   // inside an oversize line
	skip     int64  // bytes still to discard before the first line
	read     int64  // bytes taken from the stream
	done     int64  // read, as of the end of the last complete line
	oversize uint64
}

func newLineScanner(r io.Reader, maxLine int) *lineScanner {
	return &lineScanner{br: bufio.NewReaderSize(r, readChunk), maxLine: maxLine}
}

// scan feeds lines to fn until the stream ends (nil). It returns early with
// errStopped when stop says so, with errPaused when *budget is spent (every
// byte taken from the stream is charged to it; nil means no budget), and
// with errTooLarge once the stream has yielded more than limit bytes. After
// errStopped and errPaused the next call continues where this one left off.
func (s *lineScanner) scan(budget *int64, limit int64, stop func() bool, fn func(line []byte)) error {
	charge := func(n int) error {
		s.read += int64(n)
		if budget != nil {
			*budget -= int64(n)
		}
		if s.read > limit {
			return errTooLarge
		}
		return nil
	}
	for {
		if stop() {
			return errStopped
		}
		if budget != nil && *budget <= 0 {
			return errPaused
		}
		if s.skip > 0 {
			// Lines already handed on by an earlier reader of this
			// stream: passed over, at the same price as reading them.
			n := s.skip
			if n > readChunk {
				n = readChunk
			}
			d, derr := s.br.Discard(int(n))
			s.skip -= int64(d)
			err := charge(d)
			s.done = s.read
			if err != nil {
				return err
			}
			if derr != nil {
				if derr == io.EOF {
					return nil
				}
				return derr
			}
			continue
		}
		frag, rerr := s.br.ReadSlice('\n')
		if err := charge(len(frag)); err != nil {
			return err
		}
		complete := rerr == nil
		switch {
		case s.dropping:
			if complete {
				s.dropping = false
				s.oversize++
			}
		case len(s.line)+len(frag) > s.maxLine+1:
			s.line = s.line[:0]
			if complete {
				s.oversize++
			} else {
				s.dropping = true
			}
		case complete:
			if len(s.line) == 0 {
				fn(frag[:len(frag)-1])
			} else {
				s.line = append(s.line, frag...)
				fn(s.line[:len(s.line)-1])
				s.line = s.line[:0]
			}
		default:
			s.line = append(s.line, frag...)
		}
		if complete {
			s.done = s.read
		}
		if rerr != nil && rerr != bufio.ErrBufferFull {
			if rerr == io.EOF {
				return nil
			}
			return rerr
		}
	}
}

var (
	errStopped = errors.New("stopped")
	errPaused  = errors.New("byte budget spent")
)

// readDocument returns the whole file when it fits the document bound.
func readDocument(f *os.File, size int64) ([]byte, error) {
	if size > maxDocument {
		return nil, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDocument {
		return nil, errTooLarge
	}
	return b, nil
}
