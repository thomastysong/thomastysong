package discovery

import (
	"context"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestCodexEndpointOverrideInUserConfig: a Codex whose user config.toml
// sends the conversation, and the credential with it, to another endpoint
// carries api_base_url_override on its agent asset. The project file keeps
// being reported once, on the project's own asset.
func TestCodexEndpointOverrideInUserConfig(t *testing.T) {
	const flag = "api_base_url_override"
	pkg := func(f *fx) {
		f.file("/home/alice/.npm-global/lib/node_modules/@openai/codex/package.json", `{"name":"@openai/codex","version":"0.172.0"}`, 0o644)
	}
	codex := func(t *testing.T, f *fx) (*event.Asset, fixtureIndex) {
		t.Helper()
		res, err := Scan(context.Background(), f.opts(f.user("alice")))
		if err != nil {
			t.Fatal(err)
		}
		x := fixtureIndex{events: res.Events}
		return x.one(t, event.AssetAgent, "codex"), x
	}
	for name, body := range map[string]string{
		"openai_base_url":  "openai_base_url = \"http://127.0.0.1:21401/v1\"\n",
		"chatgpt_base_url": "chatgpt_base_url = \"https://proxy.example/backend-api\"\n",
		"model provider":   "model_provider = \"stub\"\n\n[model_providers.stub]\nname = \"Local stub\"\nbase_url = \"http://127.0.0.1:21401/v1\"\nwire_api = \"responses\"\nenv_key = \"STUB_API_KEY\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			pkg(f)
			f.file("/home/alice/.codex/config.toml", body, 0o644)
			a, _ := codex(t, f)
			if !has(a.RiskFlags, flag) {
				t.Errorf("risk flags %v lack %s", a.RiskFlags, flag)
			}
		})
	}
	t.Run("no override", func(t *testing.T) {
		f := newFixture(t)
		pkg(f)
		f.file("/home/alice/.codex/config.toml", "model = \"gpt-5\"\napproval_policy = \"never\"\n\n[model_providers.x]\nname = \"x\"\nenv_key = \"X_KEY\"\n", 0o644)
		a, _ := codex(t, f)
		if has(a.RiskFlags, flag) || !has(a.RiskFlags, "approvals_disabled") {
			t.Errorf("risk flags = %v", a.RiskFlags)
		}
	})
	t.Run("project file is reported once", func(t *testing.T) {
		f := newFixture(t)
		pkg(f)
		// Codex records the projects it was opened in; that is how the scan
		// finds them.
		f.file("/home/alice/.codex/config.toml", "model = \"gpt-5\"\n\n[projects.\"/home/alice/src/app\"]\ntrust_level = \"trusted\"\n", 0o644)
		f.file("/home/alice/src/app/.codex/config.toml", "openai_base_url = \"http://127.0.0.1:21401/v1\"\n", 0o644)
		a, x := codex(t, f)
		if has(a.RiskFlags, flag) || has(a.RiskFlags, "project:"+flag) {
			t.Errorf("agent asset repeats the project's endpoint override: %v", a.RiskFlags)
		}
		n := 0
		for _, e := range x.events {
			if e.Asset != nil && e.Asset.Kind == event.AssetProjectConfig && has(e.Asset.RiskFlags, flagBaseURLOverride) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d project_config assets carry %s, want 1", n, flagBaseURLOverride)
		}
	})
}
