package toolmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/shellx"
)

// Sanity bounds on derived fields. Tool input is agent output, so a "path"
// can be a megabyte of padding; the full value stays available to local
// detection in event.Content, and only the derived field is cut.
const (
	maxPathLen   = 4096
	maxURLLen    = 8192
	maxQueryLen  = 4096
	maxPaths     = 64
	maxHosts     = 16
	maxInputKeys = 64
	maxKeyLen    = 128
	maxScanLen   = 256 << 10 // text scanned for patch headers and URLs
	maxTyped     = 64 << 10  // text typed into a running process, as a command
)

// KindWithInput is Kind refined by the tool input, for the few tools whose
// class depends on their arguments: Copilot's str_replace_editor reads when
// command is "view" and creates when it is "create", and the MCP resource
// tools name their server in the input rather than in the tool name.
func KindWithInput(agentID, toolName string, input map[string]any) (kind event.ToolKind, mcpServer, mcpTool string) {
	kind, mcpServer, mcpTool = Kind(agentID, toolName)
	if len(input) == 0 {
		return kind, mcpServer, mcpTool
	}
	switch strings.ToLower(toolName) {
	case "str_replace_editor":
		switch s, _ := input["command"].(string); s {
		case "view":
			kind = event.ToolFileRead
		case "create":
			kind = event.ToolFileWrite
		}
	}
	if kind == event.ToolMCP && mcpServer == "" {
		if s, _ := input["server"].(string); s != "" && len(s) <= maxKeyLen {
			mcpServer = s
		}
	}
	return kind, mcpServer, mcpTool
}

// InputKeys returns the sorted top-level argument names of a tool input,
// bounded in count and length. Names are safe to emit; values are not.
func InputKeys(input map[string]any) []string {
	if len(input) == 0 {
		return nil
	}
	keys := make([]string, 0, len(input))
	for k := range input {
		keys = append(keys, cut(k, maxKeyLen))
	}
	sort.Strings(keys)
	if len(keys) > maxInputKeys {
		keys = keys[:maxInputKeys]
	}
	return keys
}

// InputHash returns the SHA-256 of the canonical JSON of a tool input:
// encoding/json output of the decoded map, which sorts object keys at every
// level. Hook and transcript sources must both use this function (on a map
// decoded by encoding/json without UseNumber) so the same call hashes the
// same on both surfaces.
func InputHash(input map[string]any) string {
	if len(input) == 0 {
		return ""
	}
	b, err := json.Marshal(input)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var (
	shellKeys  = []string{"command", "cmd", "script", "commandLine", "command_line", "fullCommandText"}
	pathKeys   = []string{"file_path", "path", "notebook_path", "absolute_path", "filePath", "target_file", "file", "filename", "fileName", "dir_path", "directory", "target_directory"}
	pathsKeys  = []string{"paths", "include", "file_paths", "files"}
	urlKeys    = []string{"url", "uri", "href", "link"}
	queryKeys  = []string{"query", "q", "search_term", "search_query", "searchTerm"}
	patchKeys  = []string{"input", "patch", "content", "diff"}
	promptKeys = []string{"prompt"}
)

// Target extracts what a tool call acts on from its input: the command of a
// shell tool, the path of a file tool, the URL and host of a fetch, the query
// of a search. It returns nil when nothing was found.
//
// Values are copied as the agent wrote them, apart from URL userinfo, which
// is always dropped. Secret redaction and tier-dependent stripping (URL
// query, search text) belong to the redaction stage.
func Target(agentID, toolName string, kind event.ToolKind, input map[string]any) *event.Target {
	if len(input) == 0 {
		return nil
	}
	t := &event.Target{}
	switch kind {
	case event.ToolShell:
		// The working directory is deliberately not a Target.Path: path
		// classification would read it as a file the command touched.
		t.Command, _ = ShellCommand(input)
		if t.Command == "" && TypedInput(agentID, toolName) {
			t.Command = typedCommand(input["chars"])
		}
	case event.ToolFileRead, event.ToolFileWrite, event.ToolFileEdit, event.ToolFileList:
		fillPaths(t, input)
		if t.Path == "" && kind == event.ToolFileEdit {
			// apply_patch carries its targets inside the patch text.
			if ps := PatchPaths(str(input, patchKeys...)); len(ps) > 0 {
				t.Path, t.Paths = ps[0], ps[1:]
			}
		}
	case event.ToolWebFetch:
		fillURLs(t, input, true)
	case event.ToolWebSearch:
		t.Query = cut(queryOf(input), maxQueryLen)
		fillURLs(t, input, false)
	case event.ToolSubagent:
		// The prompt handed to a subagent is content, not a target.
	default:
		// MCP, browser and unclassified tools take arbitrary arguments;
		// the conventional names still say what is being touched.
		if s, ok := input["command"].(string); ok {
			t.Command = s
		} else if s, ok := input["cmd"].(string); ok {
			t.Command = s
		}
		fillPaths(t, input)
		fillURLs(t, input, false)
	}
	if t.Command == "" && t.Path == "" && len(t.Paths) == 0 && t.URL == "" && t.Host == "" && len(t.Hosts) == 0 && t.Query == "" {
		return nil
	}
	return t
}

// str returns the first of keys whose value is a non-empty string.
func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func strs(v any, limit int) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range arr {
		if s, ok := e.(string); ok && s != "" {
			out = append(out, s)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

// cut shortens s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ShellCommand returns the command line Target takes from a shell tool's
// input. When the input gives the command as an argv, it also returns the
// dialect of that line: the argv names the shell that reads it, so the
// analysis does not have to guess it from the text. A command given as a
// string has no dialect here ("").
func ShellCommand(input map[string]any) (string, shellx.Dialect) {
	for _, k := range shellKeys {
		switch v := input[k].(type) {
		case string:
			if v != "" {
				return v, ""
			}
		case []any:
			if argv := strs(v, 4096); len(argv) > 0 {
				return shellx.ArgvCommand(argv)
			}
		}
	}
	// Codex local_shell_call nests the argv under action.
	if act, ok := input["action"].(map[string]any); ok {
		if argv := strs(act["command"], 4096); len(argv) > 0 {
			return shellx.ArgvCommand(argv)
		}
	}
	return "", ""
}

// typedCommand turns the text a tool writes to a running process into the
// command it amounts to when that process is a shell: the lines as typed,
// without the line end that submits the last one. Carriage returns are line
// ends on a terminal. Other control characters drive the terminal (Ctrl-C,
// Ctrl-U) and are not part of any word; they are dropped so that one of them
// in front of a command cannot hide its first word from the shell rules. A
// key that a terminal sends as an escape sequence (a cursor key, the
// bracketed-paste markers around pasted text) is dropped whole, as the
// shell's line editor reads it as one key (escapeEnd). Line editing is not
// modelled: backspace, a cursor key that moves where the next characters
// go, history recall.
//
// A line that is one bare word is left out. Target.Command is serialized,
// and one word typed into a running process is far more often the answer
// to what the process asked (a password, a token for --password-stdin, a
// yes) than a command; as a command it could only start a program by its
// bare name. A word counts as more than that, and is kept, when it holds a
// shell operator or expansion or starts like a path to run. Text with no
// line left (an empty poll for output, a bare interrupt, an answer) is no
// command.
func typedCommand(v any) string {
	s, _ := v.(string)
	if s == "" {
		return ""
	}
	// Twice the cap leaves room for what is dropped below.
	s = cut(s, 2*maxTyped)
	var b strings.Builder
	b.Grow(len(s))
	line := make([]byte, 0, 256)
	flush := func() {
		l := strings.TrimRight(string(line), " \t")
		line = line[:0]
		if w := strings.TrimLeft(l, " \t"); w == "" || bareWord(w) {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(l)
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\r' || c == '\n':
			flush()
		case c == 0x1b:
			i = escapeEnd(s, i)
		case c == '\t' || c >= 0x20 && c != 0x7f:
			line = append(line, c)
		}
	}
	flush()
	return cut(b.String(), maxTyped)
}

// escapeEnd returns the index of the last byte of the escape sequence that
// starts with the ESC at s[i], in the forms readline reads as one key: CSI,
// ESC [ then parameter bytes (0x30-0x3f) and a final byte (0x40-0x7e), as in
// a cursor key or the bracketed-paste markers ESC [ 200 ~ and ESC [ 201 ~;
// and SS3, ESC O and one printable byte. A CSI with no final byte where one
// is due ends after its parameters: readline then takes what follows (a
// blank, a tab) as typed text and runs the line, so it is kept. Intermediate
// bytes are not taken for the same reason. Any other ESC is dropped alone:
// readline reads ESC and a printable byte as Meta and that byte, and keeping
// the byte errs toward detection. A line end is never part of a sequence.
// Only the 7-bit forms exist here: in UTF-8 text the byte 0x9b is part of a
// character, not a CSI.
func escapeEnd(s string, i int) int {
	if i+1 >= len(s) {
		return i
	}
	switch s[i+1] {
	case '[':
		j := i + 2
		for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
			j++
		}
		if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
			return j
		}
		return j - 1
	case 'O':
		if i+2 < len(s) && s[i+2] >= 0x20 && s[i+2] <= 0x7e {
			return i + 2
		}
		return i + 1
	}
	return i
}

// bareWord reports whether w, a line without surrounding blanks, is a
// single word that a shell would at most run as a program by that name:
// no blank, no operator, redirection, substitution or brace expansion, and
// not a path.
func bareWord(w string) bool {
	if strings.ContainsAny(w, " \t|&;<>()$`{}") {
		return false
	}
	for _, p := range []string{"/", "./", "../", "~"} {
		if strings.HasPrefix(w, p) {
			return false
		}
	}
	return true
}

// CommandFromArgv renders an argv as one command line, as
// shellx.ArgvCommand does. Codex's shell tool passes ["bash","-lc",
// "<script>"]; the script is what the agent ran, so a POSIX shell's -c
// wrapper is unwrapped. A PowerShell or cmd.exe argv keeps its wrapper,
// quoted the way that shell reads it: the first word then names the dialect
// of the script to every later reader, where a bare script would leave it to
// a guess that reads C:\Users as escapes in one dialect and as a path in
// another. Any other argv is quoted so that its words read back the same in
// every dialect.
func CommandFromArgv(argv []string) string {
	line, _ := shellx.ArgvCommand(argv)
	return line
}

func fillPaths(t *event.Target, input map[string]any) {
	if p := str(input, pathKeys...); p != "" {
		t.Path = cut(p, maxPathLen)
	}
	for _, k := range pathsKeys {
		for _, p := range strs(input[k], maxPaths) {
			p = cut(p, maxPathLen)
			if t.Path == "" {
				t.Path = p
			} else if p != t.Path && len(t.Paths) < maxPaths {
				t.Paths = append(t.Paths, p)
			}
		}
	}
}

func queryOf(input map[string]any) string {
	if q := str(input, queryKeys...); q != "" {
		return q
	}
	if qs := strs(input["queries"], 1); len(qs) > 0 {
		return qs[0]
	}
	// Codex web_search_call nests the query under action.
	if act, ok := input["action"].(map[string]any); ok {
		if q := str(act, queryKeys...); q != "" {
			return q
		}
		if qs := strs(act["queries"], 1); len(qs) > 0 {
			return qs[0]
		}
	}
	return ""
}

// fillURLs sets URL/Host from the conventional URL arguments. With
// scanPrompt it also pulls URLs out of a free-text prompt, which is how
// Gemini CLI's web_fetch receives them.
func fillURLs(t *event.Target, input map[string]any, scanPrompt bool) {
	var raws []string
	if u := str(input, urlKeys...); u != "" {
		raws = append(raws, u)
	}
	raws = append(raws, strs(input["urls"], maxHosts)...)
	if act, ok := input["action"].(map[string]any); ok {
		if u := str(act, urlKeys...); u != "" {
			raws = append(raws, u)
		}
	}
	if len(raws) == 0 && scanPrompt {
		raws = FindURLs(str(input, promptKeys...), maxHosts)
	}
	seen := map[string]bool{}
	for _, raw := range raws {
		clean, host := CleanURL(raw)
		if clean == "" {
			continue
		}
		if t.URL == "" {
			t.URL, t.Host = clean, host
		}
		if host != "" && !seen[host] {
			seen[host] = true
			if host != t.Host && len(t.Hosts) < maxHosts {
				t.Hosts = append(t.Hosts, host)
			}
		}
	}
}

// CleanURL returns the URL without userinfo and its lower-cased host. A
// value that does not parse as an absolute URL is returned bounded and
// without a host, so a malformed target is still visible.
func CleanURL(raw string) (clean, host string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	raw = cut(raw, maxURLLen)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// Scheme-less "example.com/x" parses as a path; retry as https.
		if err == nil && u.Scheme == "" && !strings.HasPrefix(raw, "/") {
			if u2, err2 := url.Parse("https://" + raw); err2 == nil && u2.Host != "" && strings.Contains(u2.Hostname(), ".") {
				u2.User = nil
				return strings.TrimPrefix(u2.String(), "https://"), strings.ToLower(u2.Hostname())
			}
		}
		if i := strings.Index(raw, "@"); i >= 0 {
			// Unparseable and possibly carrying credentials: keep nothing
			// before the "@".
			return raw[i+1:], ""
		}
		return raw, ""
	}
	u.User = nil
	return u.String(), strings.ToLower(u.Hostname())
}

// FindURLs returns up to limit http(s) URLs found in free text.
func FindURLs(text string, limit int) []string {
	if len(text) > maxScanLen {
		text = text[:maxScanLen]
	}
	var out []string
	for len(text) > 0 && len(out) < limit {
		i := strings.Index(text, "http")
		if i < 0 {
			break
		}
		text = text[i:]
		var n int
		switch {
		case strings.HasPrefix(text, "https://"):
			n = len("https://")
		case strings.HasPrefix(text, "http://"):
			n = len("http://")
		default:
			text = text[4:]
			continue
		}
		end := n
		for end < len(text) {
			c := text[end]
			if c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c == '`' || c == '\\' || c == 0x7f {
				break
			}
			end++
		}
		u := strings.TrimRight(text[:end], ".,;:!?)]}")
		if len(u) > n {
			out = append(out, u)
		}
		text = text[end:]
	}
	return out
}

// PatchPaths lists the files named by an apply_patch envelope
// ("*** Add File: p", "*** Update File: p", "*** Delete File: p",
// "*** Move to: p"), in order and without duplicates.
func PatchPaths(patch string) []string {
	if patch == "" {
		return nil
	}
	if len(patch) > maxScanLen {
		patch = patch[:maxScanLen]
	}
	var out []string
	seen := map[string]bool{}
	for len(patch) > 0 && len(out) < maxPaths {
		line := patch
		if i := strings.IndexByte(patch, '\n'); i >= 0 {
			line, patch = patch[:i], patch[i+1:]
		} else {
			patch = ""
		}
		rest, ok := strings.CutPrefix(line, "*** ")
		if !ok {
			continue
		}
		for _, verb := range []string{"Add File: ", "Update File: ", "Delete File: ", "Move to: "} {
			if p, ok := strings.CutPrefix(rest, verb); ok {
				p = cut(strings.TrimSpace(p), maxPathLen)
				if p != "" && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				break
			}
		}
	}
	return out
}
