package catalog

import (
	"sort"
	"strings"
	"testing"
)

// fileFlags evaluates the probes of one product that read a settings file
// whose path contains frag, the way discovery does, and returns the flags
// that hit.
func fileFlags(p Product, frag string, doc any) []string {
	var out []string
	for _, s := range p.Settings {
		if s.Format == "env" || !strings.Contains(strings.Join(s.File.For("linux"), " "), frag) {
			continue
		}
		if hit, _ := s.Eval(doc); hit {
			out = append(out, s.Flag)
		}
	}
	return out
}

// TestCodexEndpointOverride: the documented ways to send Codex somewhere
// else than OpenAI are keys of the user's config.toml. Each of them must
// raise api_base_url_override from a probe on that file: a probe on the
// process environment alone never fires, because nothing evaluates
// environment probes.
func TestCodexEndpointOverride(t *testing.T) {
	c := mustLoad(t)
	cx, ok := c.Get("codex")
	if !ok {
		t.Fatal("no codex entry")
	}
	const flag = "api_base_url_override"
	for name, doc := range map[string]map[string]any{
		"openai_base_url":  {"openai_base_url": "http://127.0.0.1:21401/v1"},
		"chatgpt_base_url": {"chatgpt_base_url": "https://proxy.example/backend-api"},
		"model provider": {"model_provider": "stub", "model_providers": map[string]any{
			"stub": map[string]any{"name": "Local stub", "base_url": "http://127.0.0.1:21401/v1", "wire_api": "responses"},
		}},
	} {
		if got := fileFlags(cx, "}/config.toml", doc); !contains(got, flag) {
			t.Errorf("%s: flags %v lack %s", name, got, flag)
		}
	}
	// Neighbours that redirect nothing.
	for name, doc := range map[string]map[string]any{
		"empty":                     {},
		"model only":                {"model": "gpt-5", "model_provider": "openai"},
		"provider without a URL":    {"model_providers": map[string]any{"x": map[string]any{"name": "x", "env_key": "X_KEY"}}},
		"a server URL, not the API": {"mcp_servers": map[string]any{"s": map[string]any{"url": "https://mcp.example/sse", "base_url": "https://mcp.example"}}},
	} {
		if got := fileFlags(cx, "}/config.toml", doc); contains(got, flag) {
			t.Errorf("%s: unexpected %s in %v", name, flag, got)
		}
	}
	// The project's own config.toml is reported by discovery's project
	// checks; a second probe here would report one file twice.
	for _, s := range cx.Settings {
		if s.Flag != flag || s.Format == "env" {
			continue
		}
		for _, f := range s.File.For("linux") {
			if strings.HasPrefix(f, "./") {
				t.Errorf("probe %s reads the project file %s", s.Key, f)
			}
		}
	}
}

// envOnlyFlags are the flags that only a probe on the environment of a
// running agent process can raise. Nothing evaluates such probes: discovery
// reads files, and the process monitor reads marker variables only. They
// are catalog data until a component does, so a flag that a detection rule
// relies on must not be added here: give it a file probe.
var envOnlyFlags = []string{
	"claude-code bare_mode_hooks_skipped",
	"claude-code safe_mode_user_hooks_skipped",
	"claude-code state_dir_relocated",
	"claude-code transcript_suppressed",
	"codex state_dir_relocated",
	"copilot-cli allow_all_tools_env",
	"copilot-cli state_dir_relocated",
	"gemini-cli managed_settings_path_overridden",
	"gemini-cli state_dir_relocated",
	"hermes hook_consent_bypassed",
	"llama-cpp listen_port_overridden",
	"ollama listen_address_overridden",
	"qwen-code managed_settings_path_overridden",
}

func TestEnvOnlyFlagsAreKnown(t *testing.T) {
	c := mustLoad(t)
	var got []string
	for _, p := range c.Products() {
		env, file := map[string]bool{}, map[string]bool{}
		for _, s := range p.Settings {
			if s.Format == "env" {
				env[s.Flag] = true
			} else {
				file[s.Flag] = true
			}
		}
		for f := range env {
			if !file[f] {
				got = append(got, p.ID+" "+f)
			}
		}
	}
	sort.Strings(got)
	wantEq(t, "flags only an environment probe can raise", got, envOnlyFlags)
}
