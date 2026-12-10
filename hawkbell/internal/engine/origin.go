package engine

import (
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

// Prompts nobody typed.
//
// Claude Code submits some text on its own behalf through the channel a
// prompt takes: when a background subagent finishes, its report arrives as a
// UserPromptSubmit hook event and as a user record in the session log, both
// opening with <task-notification>. The session log says whose text it is
// (origin.kind) and its parser labels the record origin=<kind>; the hook
// payload has no such field. Such a record is input to the model and is
// evaluated like any prompt, but the session summary does not count it as a
// prompt.
//
// The hook record is the one that is written, so it takes the answer from
// its session-log twin: at once when the twin was held, in the buffered
// record when the twin arrives before the next write, and in the count
// alone when the hook record has already been written (it then keeps the
// label it was written with). Until the twin has answered, a Claude Code
// hook prompt that opens with the marker is taken for a notification. Anyone
// can type the marker, and a hook record is written by the account it
// describes, which is why the twin's answer replaces what the hook record
// says in either direction.

const (
	labelOrigin            = "origin"
	originTaskNotification = "task-notification"
	taskNotificationOpen   = "<task-notification>"
)

// guessOrigin labels a Claude Code hook prompt that opens with the
// task-notification marker.
func guessOrigin(ev *event.Event) {
	if ev.Type != event.TypePromptSubmit || ev.Source != event.SourceHook || ev.Labels[labelOrigin] != "" {
		return
	}
	if ev.Agent == nil || toolmap.Canonical(ev.Agent.ID) != toolmap.AgentClaude || ev.Content == nil {
		return
	}
	if !strings.HasPrefix(strings.TrimLeft(ev.Content.PromptText, " \t\r\n"), taskNotificationOpen) {
		return
	}
	if ev.Labels == nil {
		ev.Labels = map[string]string{}
	}
	ev.Labels[labelOrigin] = originTaskNotification
}

// hookPrompt settles the origin of a hook prompt record before it is
// processed and notes on its entry how it will be counted. twin is the held
// session-log record of the same submission, or nil.
func hookPrompt(ent *corrEntry, ev, twin *event.Event) {
	if ev.Type != event.TypePromptSubmit {
		return
	}
	if twin != nil && twin.Source == event.SourceTranscript {
		if o := twin.Labels[labelOrigin]; o != "" {
			if ev.Labels == nil {
				ev.Labels = map[string]string{}
			}
			ev.Labels[labelOrigin] = o
		} else {
			delete(ev.Labels, labelOrigin)
		}
		ent.originKnown = true
	} else {
		guessOrigin(ev)
	}
	ent.typed = ev.Labels[labelOrigin] == ""
}

// twinOrigin applies what the session-log twin of a processed hook prompt
// says about its origin.
func (p *Pipeline) twinOrigin(ent *corrEntry, twin *event.Event, s *session) {
	if twin.Type != event.TypePromptSubmit || twin.Source != event.SourceTranscript || !ent.hook || ent.originKnown {
		return
	}
	ent.originKnown = true
	o := twin.Labels[labelOrigin]
	switch {
	case o != "" && ent.typed:
		// Counted as typed; it was not.
		ent.typed = false
		if s != nil && s.prompts > 0 {
			s.prompts--
			s.dirty = true
		}
	case o == "" && !ent.typed:
		// A person typed it (the marker, say).
		ent.typed = true
		if s != nil {
			s.prompts++
			s.dirty = true
		}
	}
	out := ent.out
	if out == nil || out.Source != event.SourceHook || out.Labels[labelOrigin] == o {
		return
	}
	// Still buffered: the record is written with the twin's answer.
	orig := out.Labels
	next := make(map[string]string, len(orig)+1)
	for k, v := range orig {
		next[k] = v
	}
	if o != "" {
		next[labelOrigin] = o
	} else {
		delete(next, labelOrigin)
	}
	out.Labels = next
	if !p.lineFits(out) {
		out.Labels = orig
	}
}
