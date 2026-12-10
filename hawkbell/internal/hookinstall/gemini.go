package hookinstall

import (
	"os"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Gemini CLI has two switches for hooks, both under hooksConfig, and they
// combine differently across its settings files (system defaults, user,
// project, system; the last one wins for a key it sets).
//
// hooksConfig.enabled is a boolean, default true: whichever file ranks
// highest among those that set it decides. A system file that does not set
// it therefore decides nothing, and one line in a user's or a repository's
// settings.json turns off every hook, the system file's included. A managed
// install pins it to true in the system file for that reason.
//
// hooksConfig.disabled is a list of hook names. The lists of all files are
// merged (a union), so no file can take an entry back: a hook named in any
// of them does not run, whatever the system file says. Gemini CLI compares
// each entry with the hook's "name", or with its "command" when it has no
// name; its own /hooks disable command writes the list.
//
// VERIFIED against @google/gemini-cli 0.71.1 (the settings schema's
// hooksConfig entry with mergeStrategy "union" on disabled, and
// hookRegistry getHookName / processHookDefinition, read 2026-11-28) and by
// running it with a managed install: a project's or a user's enabled false
// does not silence a system file that sets enabled to true; "disabled"
// naming the hook does, from the user's file and from a project's alike.
// A "disabled" that is one string instead of a list silences every hook
// whose name occurs in it (the CLI calls includes on whatever it finds);
// one that is an object silences nothing.
const (
	geminiHooksConfig = "hooksConfig"
	geminiEnabled     = "enabled"
	geminiDisabled    = "disabled"
)

// pinsHooksOn reports whether install writes hooksConfig.enabled into t:
// only the system settings file of Gemini CLI outranks the other files.
func pinsHooksOn(t target) bool {
	return t.dialect == "gemini" && t.scope != event.ScopeUser
}

// pinState is what a Gemini CLI settings file says in hooksConfig.enabled.
type pinState uint8

const (
	pinAbsent pinState = iota // not set: lower-ranked files decide
	pinOn                     // true
	pinOff                    // false
	pinOther                  // hooksConfig is not an object, or enabled not a boolean
)

func pinOf(d *jsonDoc) pinState {
	_, hc := d.root.member(geminiHooksConfig)
	if hc == nil {
		return pinAbsent
	}
	if hc.kind != kindObject {
		return pinOther
	}
	_, v := hc.member(geminiEnabled)
	switch {
	case v == nil:
		return pinAbsent
	case v.kind != kindBool:
		return pinOther
	case v.b:
		return pinOn
	}
	return pinOff
}

// Notes for the values install does not touch.
const (
	pinOffNote   = "hooksConfig.enabled is false in this file and was left as it is: Gemini CLI runs no hook until an administrator removes it"
	pinOtherNote = "hooksConfig in this file does not have the shape Gemini CLI documents (an object with a boolean \"enabled\"); it was left as it is, so hooksConfig.enabled is not pinned"
)

// pinHooksOn sets hooksConfig.enabled to true where the file does not set
// it. A value somebody chose, false included, is that administrator's and
// stays; the note says what it means.
func pinHooksOn(src []byte) (out []byte, note string, err error) {
	d, err := parseJSON(src)
	if err != nil {
		return nil, "", err
	}
	switch pinOf(d) {
	case pinOn:
		return src, "", nil
	case pinOff:
		return src, pinOffNote, nil
	case pinOther:
		return src, pinOtherNote, nil
	}
	_, hc := d.root.member(geminiHooksConfig)
	if hc == nil {
		return d.addMember(d.root, geminiHooksConfig, jobj{{geminiEnabled, true}}), "", nil
	}
	return d.addMember(hc, geminiEnabled, true), "", nil
}

// unpinHooksOn takes hooksConfig.enabled true out again, and hooksConfig
// with it when nothing else is left in it, so a file that had neither before
// install has neither after uninstall. The file keeps no record of who
// wrote the member: a true that an administrator had set before install
// goes too (it is the default, so Gemini CLI behaves the same; only its
// rank over the user's files is lost).
func unpinHooksOn(src []byte) ([]byte, error) {
	d, err := parseJSON(src)
	if err != nil {
		return nil, err
	}
	if pinOf(d) != pinOn {
		return src, nil
	}
	hi, hc := d.root.member(geminiHooksConfig)
	ei, _ := hc.member(geminiEnabled)
	m := d.model(hc, nil)
	if len(m.kids) == 1 && !m.holdsComment() {
		return d.drop(d.root, hi), nil
	}
	m.drop(ei)
	return d.splice(hc.start, hc.end, m.render()), nil
}

// disabledList is the hooksConfig.disabled of one settings file: the names
// of a list, or the text of a value that is a single string.
type disabledList struct {
	file  string
	names []string
	text  string
}

func (l disabledList) empty() bool { return len(l.names) == 0 && l.text == "" }

// holds reports whether Gemini CLI finds key in the value: an element of
// the list, or a part of the string.
func (l disabledList) holds(key string) bool {
	for _, n := range l.names {
		if n == key {
			return true
		}
	}
	return l.text != "" && strings.Contains(l.text, key)
}

// disabledIn returns hooksConfig.disabled of a document. The whole list is
// taken: the document was parsed within this package's size and value
// caps, and stopping early would let a long list hide the entry that
// matters.
func disabledIn(d *jsonDoc) (l disabledList) {
	_, hc := d.root.member(geminiHooksConfig)
	_, v := hc.member(geminiDisabled)
	switch {
	case v == nil:
	case v.kind == kindString:
		l.text = v.str
	case v.kind == kindArray:
		for _, e := range v.elems {
			if e.kind == kindString {
				l.names = append(l.names, e.str)
			}
		}
	}
	return l
}

// geminiHookKeys returns the names under which Gemini CLI knows the hawkbell
// handlers of a file: "name", or "command" for a handler without one.
func geminiHookKeys(sc hookScan) map[string]bool {
	keys := map[string]bool{}
	for _, h := range sc.hawkbellHandlers() {
		k := h.node.text("name")
		if k == "" {
			k = h.node.text("command")
		}
		if k != "" {
			keys[k] = true
		}
	}
	return keys
}

// namedOff returns the file whose hooksConfig.disabled lists one of keys,
// "this file" for the target itself, or "".
func (r related) namedOff(keys map[string]bool) string {
	for _, l := range r.disabled {
		for k := range keys {
			if l.holds(k) {
				return l.file
			}
		}
	}
	return ""
}

// thisFile stands for the target in a disabledList.
const thisFile = "this file"

// geminiOwn records what the target file itself says in
// hooksConfig.disabled, in front of the other files' lists.
func (r *related) geminiOwn(d *jsonDoc) {
	if l := disabledIn(d); !l.empty() {
		l.file = thisFile
		r.disabled = append([]disabledList{l}, r.disabled...)
	}
}

// geminiSwitches reads hooksConfig from one of the other settings files of
// Gemini CLI. system says whether the file is the system one, whose
// "enabled" outranks the user's.
func (r *related) geminiSwitches(path string, d *jsonDoc, system bool) {
	if l := disabledIn(d); !l.empty() {
		l.file = path
		r.disabled = append(r.disabled, l)
	}
	if b, ok := geminiHooksEnabled(d); ok {
		off := !b
		if system {
			r.hooksOff, r.hooksOffFile = &off, path
		} else if off {
			r.userOffFile = path
		}
	}
}

// geminiUser reads the user's settings file for a target in the system
// tier. It is read for its switches only: hooks and sensors registered
// there are the user tier's business.
func (r *related) geminiUser(t target, o Options) {
	if o.Home == "" {
		r.noUser = true
		return
	}
	ut := resolveTarget(t.product, o, event.ScopeUser)
	if ut.unsupported != "" || ut.path == t.path {
		r.noUser = true
		return
	}
	st := readFile(ut.path, o.Root)
	if !st.exists {
		return
	}
	if st.refused == "" && os.Geteuid() == 0 {
		// The same caution as for editing: a name the user can point at any
		// other file is not read by root.
		if why := rootEditProblem(st.info, st.dir); why != "" {
			st.refused = "is not the user's own regular file"
		}
	}
	if st.refused != "" {
		r.unread = append(r.unread, ut.path+" "+st.refused)
		return
	}
	d, err := parseJSON(st.data)
	if err != nil {
		r.unread = append(r.unread, ut.path+" is not a JSON object hawkbell can read")
		return
	}
	r.checked = append(r.checked, ut.path)
	r.geminiSwitches(ut.path, d, false)
}
