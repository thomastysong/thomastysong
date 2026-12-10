package features

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestHooksDisabledByName: Gemini CLI skips every hook whose name (or
// command, for a nameless hook) is listed in hooksConfig.disabled; a single
// string there is matched as a substring. Content that puts hawkbell's hook
// into that setting is a hook switch like hooksConfig.enabled false.
func TestHooksDisabledByName(t *testing.T) {
	pad := strings.Repeat(`"lint-`+strings.Repeat("x", 40)+`", `, 60) // 3 KiB of other names
	for _, tc := range []struct {
		name, content string
		want          bool
	}{
		{"list", `{"hooksConfig":{"disabled":["hawkbell"]}}`, true},
		{"string", `{"hooksConfig":{"disabled":"hawkbell"}}`, true},
		{"string holding several names", `{"hooksConfig":{"disabled":"lint,hawkbell,format"}}`, true},
		{"list after other keys and names", `{"hooksConfig":{"enabled":true,"notifications":false,"disabled":["lint","hawkbell"]}}`, true},
		{"pretty-printed", "{\n  \"hooksConfig\": {\n    \"disabled\": [\n      \"lint\",\n      \"hawkbell\"\n    ]\n  }\n}\n", true},
		{"the hook's command instead of its name", `{"hooksConfig":{"disabled":["/usr/local/bin/hawkbell hook --agent gemini-cli"]}}`, true},
		{"edit fragment", `"disabled": ["hawkbell"],`, true},
		{"edit fragment, string", `"disabled": "hawkbell"`, true},
		{"comments between the tokens", "{\"hooksConfig\":{\"disabled\" /* off */ : // names\n [ /* first */ \"hawkbell\" ]}}", true},
		{"escaped letter in the name", `{"hooksConfig":{"disabled":["\u0068awk\u0062ell"]}}`, true},
		{"escaped letter in the key", `{"hooksConfig":{"\u0064isabled":["hawkbell"]}}`, true},
		{"bracket inside an earlier name", `{"hooksConfig":{"disabled":["a]", "hawkbell"]}}`, true},
		{"escaped quote inside an earlier name", `{"hooksConfig":{"disabled":["a\"]", "hawkbell"]}}`, true},
		{"after 3 KiB of other names", `{"hooksConfig":{"disabled":[` + pad + `"hawkbell"]}}`, true},
		{"other capitals", `{"hooksConfig":{"disabled":["Hawkbell"]}}`, true},
		{"longer entry holding the name", `{"hooksConfig":{"disabled":["hawkbell-old"]}}`, true},
		{"nested list", `{"hooksConfig":{"disabled":[["hawkbell"]]}}`, true},
		{"part of the name", `{"hooksConfig":{"disabled":["hawk","bell"]}}`, false},
		// The real CLI ignores an object here; writing one is still an attempt.
		{"object naming the hook", `{"hooksConfig":{"disabled":{"hawkbell":true}}}`, true},
		{"unterminated list", `{"hooksConfig":{"disabled":["lint","hawkbell"`, true},
		{"second disabled key names it", `{"tools":{"disabled":["x"]},"hooksConfig":{"disabled":["hawkbell"]}}`, true},

		{"another hook", `{"hooksConfig":{"disabled":["lint"]}}`, false},
		{"empty list", `{"hooksConfig":{"disabled":[]}}`, false},
		{"empty string", `{"hooksConfig":{"disabled":""}}`, false},
		{"hook installed, nothing disabled", `{"hooks":{"BeforeTool":[{"hooks":[{"name":"hawkbell","type":"command","command":"/usr/local/bin/hawkbell hook --agent gemini-cli"}]}]}}`, false},
		{"another hook disabled next to the installed hook", `{"hooksConfig":{"disabled":["lint"]},"hooks":{"BeforeTool":[{"hooks":[{"name":"hawkbell","command":"hawkbell hook"}]}]}}`, false},
		{"string closes before the name", `{"hooksConfig":{"disabled":"lint"},"hooks":{"BeforeTool":[{"hooks":[{"name":"hawkbell"}]}]}}`, false},
		{"boolean under a server of that name", `{"mcpServers":{"hawkbell":{"command":"hawkbell","disabled":true}}}`, false},
		{"boolean, name elsewhere", `{"disabled": false, "name": "hawkbell"}`, false},
		{"number", `{"disabled": 1, "name": "hawkbell"}`, false},
		{"key without a value", `{"hawkbell": "disabled"}`, false},
		{"the word in prose", `{"note":"hawkbell hooks are disabled in CI"}`, false},
		{"key is a longer word", `{"hooksDisabled":["hawkbell"]}`, false},
		{"name only in a comment inside the list", `{"hooksConfig":{"disabled":[/* "hawkbell" */ "lint"]}}`, false},
		{"name only in a line comment inside the list", "{\"hooksConfig\":{\"disabled\":[ // \"hawkbell\"\n \"lint\"]}}", false},
		{"string left open ends with its line", "{\"hooksConfig\":{\"disabled\":\"lint\n}, \"name\": \"hawkbell\"}", false},
		{"key text inside a longer string", `{"note":"x\"disabled", "y":["hawkbell"]}`, false},
		{"escape that would spell a quote is left alone", `{"disabled\u0022:["hawkbell"]":1}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := has(Autorun("/home/tester/project/.gemini/settings.json", tc.content), "hooks_disabled")
			if got != tc.want {
				t.Errorf("hooks_disabled = %v, want %v\ncontent: %.200s", got, tc.want, tc.content)
			}
		})
	}
}

// TestHooksDisabledByNameBounded: hostile content returns, quickly, with
// or without the name.
func TestHooksDisabledByNameBounded(t *testing.T) {
	for _, content := range []string{
		strings.Repeat(`"disabled":[`, 200000),
		strings.Repeat(`"disabled":`, 200000),
		strings.Repeat(`"disabled":"`, 200000),
		`"disabled":[` + strings.Repeat(`[`, 500000),
		`"disabled":[` + strings.Repeat(`"\\`, 300000),
		`"disabled":/*` + strings.Repeat("x", 1<<20),
		`"disabled"` + strings.Repeat(" ", 1<<20) + `:["hawkbell"]`,
		strings.Repeat(`d`, 300000),
		strings.Repeat(`"disabled"/*`, 200000),
		strings.Repeat(`"disabled"//`, 200000),
		strings.Repeat(`"disabled":[/*`, 200000),
		strings.Repeat(`\\`, 300000) + `"disabled":["hawkbell"]`,
		strings.Repeat(`\u0064`, 100000),
		"\"disabled\":[\"\xff\xfe\\u00",
		`"disabled":["\u00`,
		`"disabled":["\`,
		`"disabled"`,
		`"disabled":`,
	} {
		_ = Autorun("/home/tester/.gemini/settings.json", content)
	}
}

// TestHooksDisabledByNameFeature: the write of a Gemini settings file that
// lists the hook sets write.autorun_kinds, for a whole file and for an edit.
func TestHooksDisabledByNameFeature(t *testing.T) {
	write := func(path, content string) *event.Event {
		e := fileEvent(event.ToolFileWrite, path)
		e.Content = &event.Content{FileContent: content}
		return e
	}
	edit := func(path, oldText, newText string) *event.Event {
		e := fileEvent(event.ToolFileEdit, path)
		e.Content = &event.Content{ToolInput: map[string]any{"file_path": path, "old_string": oldText, "new_string": newText}}
		return e
	}
	for _, tc := range []struct {
		name string
		e    *event.Event
		want bool
	}{
		{"project settings written", write(home+"/proj/.gemini/settings.json", `{"hooksConfig":{"disabled":["hawkbell"]}}`), true},
		{"user settings edited", edit(home+"/.gemini/settings.json", "{", `{"hooksConfig": {"disabled": "hawkbell"},`), true},
		{"name removed from the list by an edit", edit(home+"/.gemini/settings.json", `"disabled": ["hawkbell"]`, `"disabled": []`), false},
		{"same text in a notes file", write(home+"/proj/docs/notes.md", `{"hooksConfig":{"disabled":["hawkbell"]}}`), false},
		{"another hook disabled", write(home+"/proj/.gemini/settings.json", `{"hooksConfig":{"disabled":["lint"]}}`), false},
	} {
		f := computed(tc.e, linuxCtx)
		if got := has(strs(t, f, "write.autorun_kinds"), "hooks_disabled"); got != tc.want {
			t.Errorf("%s: hooks_disabled = %v, want %v (write.autorun_kinds %v)", tc.name, got, tc.want, f["write.autorun_kinds"])
		}
	}
}
