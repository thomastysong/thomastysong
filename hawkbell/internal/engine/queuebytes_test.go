package engine

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The daemon's queue is bounded in bytes as well as in records: the units
// cap the daemon's memory (MemoryHigh 256 MiB, MemoryMax 512 MiB), and any
// local account can post OTLP records as large as the receiver's body cap.
// These tests stall the worker, so nothing leaves the queue while they
// fill it.

const queueTestRecord = 1 << 20

func bigOTel(i int) *event.Event {
	return otelRec(event.TypeToolPost, fmt.Sprintf("flood-%d", i), shell(fmt.Sprintf("toolu_fl_%d", i), "cat notes.txt"),
		output(big(queueTestRecord-8, byte('a'+i%26))+fmt.Sprintf("%08d", i)))
}

func bigHook(tag string, i int) *event.Event {
	return hook(event.TypeToolPost, fmt.Sprintf("%s-%d", tag, i), shell(fmt.Sprintf("toolu_%s_%d", tag, i), "cat notes.txt"),
		output(big(queueTestRecord-8, byte('a'+i%26))+fmt.Sprintf("%08d", i)))
}

func queueLen(h *harness) int {
	h.p.qmu.Lock()
	defer h.p.qmu.Unlock()
	return len(h.p.queue)
}

// A flood of large OTLP records fills the queue up to its byte budget, not
// its record count; the rest is dropped and counted. The daemon's own
// collectors and the collectors that wait still get in.
func TestOTelFloodIsBoundedInBytes(t *testing.T) {
	const n = 64
	h, g := gated(t, DefaultQueueSize)
	stall(t, h, g)
	mib := retained(t, h, func() {
		for i := 0; i < n; i++ {
			h.ingest(bigOTel(i))
		}
	})
	// Stats would wait for the stalled worker: the counters come after.
	in := queueLen(h)
	t.Logf("%d of %d records of 1 MiB queued, %.1f MiB retained", in, n, mib)
	// The budget and one record.
	if max := 16 + 1; in > max {
		t.Errorf("%d records of 1 MiB queued, want at most %d", in, max)
	}
	if mib > 24 {
		t.Errorf("the queue holds %.1f MiB", mib)
	}
	if d := h.p.queueDropped.Load(); d != 0 {
		t.Errorf("ingest.queue_dropped = %d: the queue had places left", d)
	}
	// A process record is the daemon's own and is not held to the budget;
	// a hook record from the spool has a budget of its own.
	proc := procStart(4242, userDev, map[string]string{"no_hook": "true"})
	h.ingest(proc)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if got := h.p.IngestWait(ctx, bigHook("spool", 0)); got != 1 {
		t.Errorf("IngestWait took %d of 1 during the flood", got)
	}
	if got := queueLen(h); got != in+2 {
		t.Errorf("queue holds %d, want %d: the process record and the hook record", got, in+2)
	}
	g.open()
	if !h.p.Processed(context.Background()) {
		t.Fatal("Processed gave up")
	}
	h.tick()
	st := h.stats()
	if got := st["ingest.bytes_dropped"]; got != uint64(n-in) || got == 0 {
		t.Errorf("ingest.bytes_dropped = %d, want %d", got, n-in)
	}
	accounted := st["ingest.processed"] + st["ingest.queue_dropped"] + st["ingest.disabled_dropped"] + st["ingest.closed_dropped"] + st["ingest.stale_dropped"] + st["ingest.bytes_dropped"]
	if accounted != st["events_in"] {
		t.Errorf("events_in %d, accounted %d (%v)", st["events_in"], accounted, st)
	}
	if st["dropped"] < st["ingest.bytes_dropped"] {
		t.Errorf("dropped %d does not include ingest.bytes_dropped %d", st["dropped"], st["ingest.bytes_dropped"])
	}
}

// The collectors that wait for room wait for byte room too: a backlog of
// large spool or session-log records goes in as the worker processes it,
// none is dropped, and all of it is processed in order.
func TestWaitingCollectorsWaitForByteRoom(t *testing.T) {
	const n = 48
	h, g := gated(t, DefaultQueueSize)
	stall(t, h, g)
	var evs []*event.Event
	for i := 0; i < n; i++ {
		evs = append(evs, bigHook("backlog", i))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	took := h.p.IngestWait(ctx, evs...)
	cancel()
	t.Logf("IngestWait took %d of %d records of 1 MiB into a stalled pipeline", took, n)
	if max := 16 + 1; took > max || took == 0 {
		t.Errorf("IngestWait took %d records of 1 MiB, want 1 to %d", took, max)
	}
	if d := h.p.queueDropped.Load(); d != 0 {
		t.Errorf("waiting collector's records dropped: %d", d)
	}
	g.open()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if rest := h.p.IngestWait(ctx2, evs[took:]...); took+rest != n {
		t.Fatalf("IngestWait handed over %d of %d", took+rest, n)
	}
	if !h.p.Processed(ctx2) {
		t.Fatal("Processed gave up")
	}
	st := h.stats()
	if st["ingest.processed"] < n || st["ingest.queue_dropped"]+st["ingest.bytes_dropped"] != 0 {
		t.Errorf("processed %d of %d, dropped %d", st["ingest.processed"], n, st["ingest.queue_dropped"]+st["ingest.bytes_dropped"])
	}
}

// What a lane holds returns to zero once its records are processed, dropped
// by the kill switch, or give up their places to the reserve of the
// collectors that wait.
func TestQueueBytesAreReleased(t *testing.T) {
	lanes := func(h *harness) (int64, int64) { return h.p.ubytes.Load(), h.p.wbytes.Load() }
	t.Run("processed", func(t *testing.T) {
		h, g := gated(t, DefaultQueueSize)
		stall(t, h, g)
		for i := 0; i < 8; i++ {
			h.ingest(bigOTel(i))
		}
		if took := h.p.IngestNow(bigHook("now", 0), bigHook("now", 1)); took != 2 {
			t.Fatalf("IngestNow took %d of 2", took)
		}
		if u, w := lanes(h); u < 8*queueTestRecord || w < 2*queueTestRecord {
			t.Errorf("lanes hold %d and %d bytes with 8 and 2 records of 1 MiB queued", u, w)
		}
		g.open()
		if !h.p.Processed(context.Background()) {
			t.Fatal("Processed gave up")
		}
		if u, w := lanes(h); u != 0 || w != 0 {
			t.Errorf("lanes hold %d and %d bytes after processing", u, w)
		}
	})
	t.Run("kill switch", func(t *testing.T) {
		var off atomic.Bool
		g := &gateSink{memSink: memSink{name: "outbox"}}
		h := newHarness(t, func(c *config.Config, o *Options) {
			o.Outbox = g
			o.Disabled = off.Load
		})
		t.Cleanup(g.open)
		stall(t, h, g)
		for i := 0; i < 4; i++ {
			h.ingest(bigOTel(i))
		}
		h.p.IngestNow(bigHook("off", 0))
		off.Store(true)
		g.open()
		eventually(t, "the worker dropped the queue", func() bool {
			u, w := lanes(h)
			return queueLen(h) == 0 && u == 0 && w == 0
		})
		if st := h.stats(); st["ingest.disabled_dropped"] != 5 {
			t.Errorf("ingest.disabled_dropped = %d, want 5", st["ingest.disabled_dropped"])
		}
	})
	t.Run("reserve", func(t *testing.T) {
		const queue = 32
		h, g := gated(t, queue)
		stall(t, h, g)
		for i := 0; i < queue; i++ {
			h.ingest(bigOTel(i % 8))
			if queueLen(h) == i { // the budget turned it away
				break
			}
		}
		u0, _ := lanes(h)
		in := queueLen(h)
		// Make the queue full by count with small records the budget
		// lets in (they are not from the OTLP receiver).
		for queueLen(h) < queue {
			h.ingest(hook(event.TypeToolPre, fmt.Sprintf("small-%d", queueLen(h)), shell(fmt.Sprintf("s%d", queueLen(h)), "ls")))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		reserve := max(queue/waitReserveShare, 1)
		if n := h.p.IngestWait(ctx, manyHooks(reserve, "w")...); n != reserve {
			t.Fatalf("IngestWait took %d, want the reserve of %d", n, reserve)
		}
		// The newest records gave up their places: small ones, so the
		// lane holds what the large ones hold and no more.
		if u, _ := lanes(h); u > u0+int64(queue-in)*int64(ringOverhead+64) {
			t.Errorf("lane holds %d bytes, at most %d expected after the reserve took small records' places", u, u0)
		}
		g.open()
		if !h.p.Processed(context.Background()) {
			t.Fatal("Processed gave up")
		}
		if u, w := lanes(h); u != 0 || w != 0 {
			t.Errorf("lanes hold %d and %d bytes after processing", u, w)
		}
	})
}

// The records waiting for their hook twin, and the telemetry waiting for
// an account, hold at most maxHeldBytes and one record each, whatever
// arrives.
func TestHeldBytesStayWithinBudget(t *testing.T) {
	h := newHarness(t, observed)
	for i := 0; i < 96; i++ {
		h.ingest(transcript(event.TypeToolPost, "held", shell(fmt.Sprintf("toolu_%d", i), "cat notes.txt"),
			output(big(queueTestRecord-8, byte('a'+i%26))+fmt.Sprintf("%08d", i))))
		h.ingest(bigOTel(i))
		h.tick()
		h.p.pmu.Lock()
		held, pend := h.p.corr.heldBytes, h.p.pendingBytes
		h.p.pmu.Unlock()
		if lim := maxHeldBytes + queueTestRecord + 4096; held > lim || pend > lim {
			t.Fatalf("after %d records: held %d, pending %d bytes, budget %d", i+1, held, pend, maxHeldBytes)
		}
	}
	if st := h.stats(); st["correlate.held_overflow"] == 0 {
		t.Error("nothing was released early")
	}
}

// markSink notes, at every write, how many records the pipeline had
// processed by then and whether Processed had already let the collectors
// past them. Write runs under pmu, so both can be read there.
type markSink struct {
	memSink
	p     *Pipeline
	marks []uint64
	early bool
}

func (m *markSink) Write(batch []*event.Event) error {
	m.mu.Lock()
	m.marks = append(m.marks, m.p.ctr.processed)
	if m.p.written.Load() >= m.p.taken {
		m.early = true
	}
	m.mu.Unlock()
	return m.memSink.Write(batch)
}

// A round of costly records can run for seconds while the OTLP receiver
// is flooded: what it has processed is written as it goes, in order, so a
// finding does not wait for the records queued after it. The collectors
// that wait still learn through Processed only once the round has ended.
// With flushEvery at zero every record's output is written before the
// next record is processed.
func TestLongRoundWritesAsItGoes(t *testing.T) {
	const n = 8
	ms := &markSink{memSink: memSink{name: "outbox"}}
	h := newHarness(t, func(c *config.Config, o *Options) { o.Outbox = ms })
	ms.p = h.p
	h.out = &ms.memSink
	// Holding pmu keeps the worker from taking the queue before all of it
	// is there: it then takes the n records in one round.
	h.p.pmu.Lock()
	ms.mu.Lock()
	ms.marks, ms.early = nil, false
	ms.mu.Unlock()
	h.p.flushEvery = 0
	evs := manyHooks(n, "round")
	h.ingest(evs...)
	h.p.pmu.Unlock()
	if !h.p.Processed(context.Background()) {
		t.Fatal("Processed gave up")
	}
	ms.mu.Lock()
	marks, early := append([]uint64(nil), ms.marks...), ms.early
	ms.mu.Unlock()
	if len(marks) != n {
		t.Fatalf("one round of %d findings was written in %d writes (processed by then: %v), want %d", n, len(marks), marks, n)
	}
	for i := 1; i < n; i++ {
		if marks[i] != marks[i-1]+1 {
			t.Errorf("writes after %v records processed, want one after each", marks)
			break
		}
	}
	if early {
		t.Error("Processed let the collectors past records before their round ended")
	}
	got := h.out.rule("HB-T-001")
	if len(got) != n {
		t.Fatalf("%d findings written, want %d", len(got), n)
	}
	for i, e := range got {
		if want := fmt.Sprintf("round-%d", i); e.Session == nil || e.Session.ID != want {
			t.Errorf("finding %d is of session %v, want %s: the output is out of order", i, e.Session, want)
			break
		}
	}
}
