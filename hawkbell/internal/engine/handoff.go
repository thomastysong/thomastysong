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
	// handoffPoll is how often a waiting hand-off looks at the queue
	// again. The worker empties the queue in one step, so there is no
	// partial progress to wait on more finely.
	handoffPoll = 2 * time.Millisecond
)

// IngestWait hands evs to the pipeline in order, waiting for room in the
// daemon's queue instead of dropping what does not fit, and returns how
// many it handed over: all of them, unless ctx ended or the pipeline was
// closed first. It fills at most half of the queue. Outside daemon mode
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
		n, open := p.enqueue(evs[done:], limit)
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
// IngestWait keeps to. It is for the end of a collector's life: what it has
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
	n, _ := p.enqueue(evs, p.qcap)
	return n
}

// enqueue appends as many of evs as the queue holds below limit, in one
// step, and wakes the worker. open is false once Close has taken the queue
// for the last time.
func (p *Pipeline) enqueue(evs []*event.Event, limit int) (n int, open bool) {
	at := p.o.Now()
	p.qmu.Lock()
	if p.qclosed {
		p.qmu.Unlock()
		return 0, false
	}
	n = min(limit-len(p.queue), len(evs))
	if n < 0 {
		n = 0
	}
	for _, ev := range evs[:n] {
		p.queue = append(p.queue, queued{ev: ev, at: at})
	}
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
	var last *event.Event
	if n := len(p.queue); n > 0 {
		last = p.queue[n-1].ev
	}
	p.qmu.Unlock()
	for {
		// The worker takes the queue with pmu held and keeps pmu until the
		// round's writes are done: with pmu in hand, a record that is no
		// longer queued has been processed and written. pmu is only tried,
		// never waited for: a round can stand behind a slow disk for as
		// long as it likes, and the caller's context must still end the
		// wait.
		if p.pmu.TryLock() {
			waiting := false
			if last != nil {
				p.qmu.Lock()
				for i := len(p.queue) - 1; i >= 0; i-- {
					if p.queue[i].ev == last {
						waiting = true
						break
					}
				}
				p.qmu.Unlock()
			}
			p.pmu.Unlock()
			if !waiting {
				return true
			}
			if p.closed.Load() {
				// Close processes what is queued; nobody is left to wait
				// for.
				return false
			}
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
