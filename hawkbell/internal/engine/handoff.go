package engine

import (
	"context"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Hand-off for collectors that read from a file and can therefore wait.
//
// Ingest never blocks: a collector that is called by something that cannot
// wait (a process event, an OTLP request) loses what does not fit into the
// queue, counted. A collector that follows files (session logs, the hook
// spools) keeps its place in them with a checkpoint, and for it a full
// queue is no reason to lose anything: it can stop reading. Two things it
// needs for that are here. IngestWait hands records over as room appears,
// so nothing is dropped, and tells the collector how many the pipeline
// took. Processed tells it when the records it handed over have been
// through the pipeline and what they produced has been written, which is
// the earliest moment its checkpoint may move past the lines they came
// from: a checkpoint written sooner loses those lines when the process is
// killed in between.

const (
	// waitShare is the part of the queue IngestWait fills: half. The rest
	// stays free for the collectors that cannot wait, so a backlog of
	// session logs does not make the pipeline drop process or telemetry
	// records.
	waitShare = 2
	// waitReserveShare sets the places kept for the collectors that wait
	// (a sixteenth of the queue, at least one): while fewer of their
	// records than that are queued, IngestWait takes records in even when
	// the queue is fuller than waitShare allows, and when it is full, in
	// the places of the newest records of the collectors that cannot
	// wait, which are dropped and counted as a full queue drops them
	// anyway. Any local process can post to the OTLP receiver faster than
	// the worker processes, and without these places such a flood keeps
	// the queue above half and the hook spools out.
	waitReserveShare = 16
	// handoffPoll is how often a waiting hand-off looks at the queue
	// again. The worker empties the queue in one step, so there is no
	// partial progress to wait on more finely.
	handoffPoll = 2 * time.Millisecond
)

// IngestWait hands evs to the pipeline in order, waiting for room in the
// daemon's queue instead of dropping what does not fit, and returns how
// many it handed over: all of them, unless ctx ended or the pipeline was
// closed first. It fills at most half of the queue, except for the places
// kept for it (waitReserveShare), which records of the collectors that
// cannot wait do not hold against it, and waits for byte room as well:
// what the collectors that wait have queued and not yet seen processed
// stays within maxQueueBytes and one record. Outside daemon mode
// there is no queue and it is Ingest. While the kill switch is on the
// records are taken and dropped, counted like any other input.
func (p *Pipeline) IngestWait(ctx context.Context, evs ...*event.Event) int {
	if len(evs) == 0 {
		return 0
	}
	if !p.async {
		if p.closed.Load() {
			return 0
		}
		p.Ingest(evs...)
		return len(evs)
	}
	limit := max(p.qcap/waitShare, 1)
	sizes := recordSizes(evs)
	done := 0
	for done < len(evs) {
		if ctx.Err() != nil || p.closed.Load() {
			break
		}
		if p.disabledNow(false) {
			n := uint64(len(evs) - done)
			p.ingested.Add(n)
			p.disabledDropped.Add(n)
			return len(evs)
		}
		n, open := p.enqueue(evs[done:], sizes[done:], limit, true)
		if !open {
			break
		}
		done += n
		if done == len(evs) {
			break
		}
		if n == 0 {
			select {
			case <-ctx.Done():
			case <-p.done:
			case <-time.After(handoffPoll):
			}
		}
	}
	return done
}

// IngestNow hands over as many of evs as fit into the queue at this moment
// and returns how many that was, without waiting and without the bound
// of half the queue IngestWait keeps to (the byte budget of the
// collectors that wait applies). It is for the end of a collector's life: what it has
// read and cannot wait to hand over any more either goes in whole, to be
// processed when the pipeline closes, or stays where the collector's
// checkpoint will find it again. Nothing is counted as dropped.
func (p *Pipeline) IngestNow(evs ...*event.Event) int {
	if len(evs) == 0 || p.closed.Load() {
		return 0
	}
	if !p.async {
		p.Ingest(evs...)
		return len(evs)
	}
	if p.disabledNow(false) {
		p.ingested.Add(uint64(len(evs)))
		p.disabledDropped.Add(uint64(len(evs)))
		return len(evs)
	}
	n, _ := p.enqueue(evs, recordSizes(evs), p.qcap, false)
	return n
}

// enqueue appends as many of evs as the queue holds below limit and the
// byte budget of the collectors that wait allows, in one step, and wakes
// the worker; sizes are the records' queuedSize. With reserve it also uses
// the places kept for the collectors that wait (waitReserveShare). open is
// false once Close has taken the queue for the last time.
func (p *Pipeline) enqueue(evs []*event.Event, sizes []int, limit int, reserve bool) (n int, open bool) {
	at, in := p.o.Now(), time.Now()
	p.qmu.Lock()
	if p.qclosed {
		p.qmu.Unlock()
		return 0, false
	}
	// fit: how many of evs the byte budget takes, the next one going in
	// while what is queued and not yet processed is below it. The worker
	// only ever releases bytes, so the room can only have grown by the
	// time they are appended.
	fit := 0
	for used := p.wbytes.Load(); fit < len(evs) && used < maxQueueBytes; fit++ {
		used += int64(sizes[fit])
	}
	n = min(limit-len(p.queue), fit)
	if n < 0 {
		n = 0
	}
	if reserve {
		if extra := min(max(p.qcap/waitReserveShare, 1)-p.qwait-n, fit-n); extra > 0 {
			// The queue never holds more than qcap: what does not fit
			// takes the places of the newest records that cannot wait.
			// There are always enough of them, because the records of
			// the collectors that wait stay within the reserve here.
			if over := len(p.queue) + n + extra - p.qcap; over > 0 {
				p.queueDropped.Add(uint64(p.dropNewestUnwaited(over)))
			}
			n += extra
		}
	}
	for i, ev := range evs[:n] {
		p.wbytes.Add(int64(sizes[i]))
		p.qseq++
		p.queue = append(p.queue, queued{ev: ev, at: at, in: in, seq: p.qseq, size: sizes[i], wait: true})
	}
	p.qwait += n
	p.qmu.Unlock()
	if n > 0 {
		p.ingested.Add(uint64(n))
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
	return n, true
}

// dropNewestUnwaited removes up to k of the newest queued records of the
// collectors that cannot wait, keeping the order of the rest, and returns
// how many it removed; qmu must be held. It looks at no more of the queue's
// tail than those k records and the waiting records among them.
func (p *Pipeline) dropNewestUnwaited(k int) int {
	q := p.queue
	keep := len(q) // q[keep:] holds the waiting records passed so far
	i := len(q) - 1
	removed := 0
	for ; i >= 0 && removed < k; i-- {
		if q[i].wait {
			keep--
			q[keep] = q[i]
			continue
		}
		p.unqueue(&q[i])
		removed++
	}
	n := copy(q[i+1:], q[keep:])
	for j := i + 1 + n; j < len(q); j++ {
		q[j] = queued{} // let the dropped records go
	}
	p.queue = q[:i+1+n]
	return removed
}

// Processed waits until every record handed over before the call has been
// through the pipeline and the round that processed it has written what it
// produced (outbox, local ring, the state batch), and reports whether that
// happened before ctx ended. Records that arrive while it waits do not
// prolong the wait.
//
// "Through the pipeline" is not always "written": a session-log or OTel
// record that waits for its hook counterpart is held in memory for up to
// HoldFor and written when that wait ends. A hook record is never held.
func (p *Pipeline) Processed(ctx context.Context) bool {
	if !p.async {
		// Ingest processed and wrote before it returned.
		return true
	}
	p.qmu.Lock()
	last := p.qseq
	p.qmu.Unlock()
	for {
		// Every record carries the number it was queued under, and a round
		// marks the numbers it took as written once its writes are done
		// (or the records were dropped). The mark is read, not pmu: under
		// a flood the worker holds pmu nearly all the time, and a round
		// can stand behind a slow disk for as long as it likes, while the
		// caller's context must still end the wait.
		if p.written.Load() >= last {
			return true
		}
		if p.closed.Load() {
			// Close processes what is queued; nobody is left to wait for.
			return false
		}
		select {
		case p.wake <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(handoffPoll):
		}
	}
}
