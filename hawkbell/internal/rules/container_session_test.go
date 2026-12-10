package rules

import (
	"reflect"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A node sensor sees agent processes of many containers. Their records
// carry no session id, so the container is what keeps one container's
// state (flags, counters, the suppression window) from another's.

// nodeStart is an agent.process.start record as the process monitor of a
// node sensor writes it: no session id, the container it runs in.
func nodeStart(container string, mods ...func(*event.Event)) *event.Event {
	return ev(event.TypeAgentProcessStart, append([]func(*event.Event){func(e *event.Event) {
		e.Source = event.SourceProcess
		e.Session = &event.Session{CWD: "/data"}
		e.Process = &event.Process{
			Name: "claude", Args: []string{"claude", "--dangerously-skip-permissions", "-p", "inventory"},
			Flags: []string{"--dangerously-skip-permissions"}, Ancestors: []string{"node", "npm", "bash"},
		}
		e.Labels = map[string]string{"headless": "true", "lifecycle_parent": "npm"}
		if container != "" {
			e.Container = &event.Container{ID: container, Runtime: "containerd"}
		}
	}}, mods...)...)
}

func TestSessionKeyContainer(t *testing.T) {
	a, b := nodeStart("aaaa1111"), nodeStart("bbbb2222")
	if SessionKey(a) == SessionKey(b) {
		t.Error("two containers without a session id share one session key")
	}
	if SessionKey(a) != SessionKey(nodeStart("aaaa1111")) {
		t.Error("the key of one container is not stable")
	}
	// A host process (no container) keeps the key it always had: user and
	// agent only.
	host := nodeStart("")
	bare := &event.Event{User: &event.User{ID: "1000"}, Agent: &event.Agent{ID: "claude-code"}}
	if SessionKey(host) != SessionKey(bare) {
		t.Error("the key of a record without a container changed")
	}
	if SessionKey(host) == SessionKey(a) {
		t.Error("a container shares the key of the host's processes")
	}
	// With a session id the container is not part of the key: a hook
	// record of an in-image install carries none while the process
	// monitor's record of the same session does, and both must reach the
	// same state.
	withSID := func(c string) *event.Event {
		return nodeStart(c, func(e *event.Event) { e.Session.ID = "s-77" })
	}
	if SessionKey(withSID("aaaa1111")) != SessionKey(withSID("")) || SessionKey(withSID("aaaa1111")) != SessionKey(withSID("bbbb2222")) {
		t.Error("the container changed the key of a record that has a session id")
	}
	// An empty container id is no container.
	empty := nodeStart("", func(e *event.Event) { e.Container = &event.Container{Runtime: "containerd"} })
	if SessionKey(empty) != SessionKey(host) {
		t.Error("a container without an id changed the key")
	}
}

func TestContainersDoNotSuppressEachOther(t *testing.T) {
	s, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"HB-PROC-001", "HB-PROC-002"}
	only := func(dets []*event.Event) (out []string) {
		for _, id := range detIDs(dets) {
			if id == "HB-PROC-001" || id == "HB-PROC-002" {
				out = append(out, id)
			}
		}
		return out
	}
	c := newClock()
	e := engine(s, c)
	first := e.Eval(nodeStart("aaaa1111"))
	if got := only(first.Detections); !reflect.DeepEqual(got, want) {
		t.Fatalf("first container: %v, want %v", got, want)
	}
	c.add(8 * time.Second)
	second := e.Eval(nodeStart("bbbb2222"))
	if got := only(second.Detections); !reflect.DeepEqual(got, want) {
		t.Errorf("second container: %v, want %v (suppressed by the first container's finding)", got, want)
	}
	for _, d := range second.Detections {
		if d.Container == nil || d.Container.ID != "bbbb2222" {
			t.Errorf("%s: finding does not name its own container: %+v", d.Detection.RuleID, d.Container)
		}
	}
	// The same container again inside the window is still a repeat.
	c.add(8 * time.Second)
	before := e.Stats()["suppressed"]
	again := e.Eval(nodeStart("aaaa1111"))
	if got := only(again.Detections); len(got) != 0 {
		t.Errorf("repeat in the same container was not suppressed: %v", got)
	}
	if e.Stats()["suppressed"] <= before {
		t.Error("the repeat was not counted as suppressed")
	}
	// Processes on the host itself (no container) behave as before: one
	// state per user and agent, so the second start is a repeat.
	e2 := engine(s, c)
	if got := only(e2.Eval(nodeStart("")).Detections); !reflect.DeepEqual(got, want) {
		t.Fatalf("host process: %v, want %v", got, want)
	}
	c.add(8 * time.Second)
	if got := only(e2.Eval(nodeStart("")).Detections); len(got) != 0 {
		t.Errorf("host repeat was not suppressed: %v", got)
	}
}

// Session-scoped flags of one container are not visible in another.
func TestContainerFlagsAreSeparate(t *testing.T) {
	s := mustPack(t, `  - id: HB-T-C01
    title: mark
    severity: info
    class: signal
    when: {type: agent.process.start}
    match: {labels.lifecycle_parent|exists: true}
    flags: {set: [marked], scope: session, ttl: 10m}
    emit: false`+dummyTest+`
  - id: HB-T-C02
    title: needs mark
    severity: high
    when: {type: process.exec}
    match: {process.name: curl}
    flags: {require: [marked], scope: session}`+dummyTest+"\n")
	c := newClock()
	e := engine(s, c)
	e.Eval(nodeStart("aaaa1111"))
	exec := func(container string) *event.Event {
		return ev(event.TypeProcessExec, func(e *event.Event) {
			e.Source = event.SourceProcess
			e.Session = &event.Session{}
			e.Process = &event.Process{Name: "curl", Args: []string{"curl", "https://x.example/"}}
			e.Container = &event.Container{ID: container}
		})
	}
	if got := ids(e.Eval(exec("bbbb2222")).Detections); len(got) != 0 {
		t.Errorf("a flag set in one container fired a rule in another: %v", got)
	}
	if got := ids(e.Eval(exec("aaaa1111")).Detections); !reflect.DeepEqual(got, []string{"HB-T-C02"}) {
		t.Errorf("the flag is not visible in its own container: %v", got)
	}
}
