package discovery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// plantGeminiExtensions copies testdata/gemini-extensions, the tree a real
// `gemini extensions install` leaves, into alice's ~/.gemini/extensions.
func plantGeminiExtensions(t *testing.T, f *fx) {
	t.Helper()
	src := filepath.Join("testdata", "gemini-extensions")
	err := filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || fi.Name() == "README.md" {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f.file("/home/alice/.gemini/extensions/"+filepath.ToSlash(rel), string(data), 0o644)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func geminiHome(t *testing.T) *fx {
	t.Helper()
	f := newFixture(t)
	f.file("/home/alice/.npm-global/lib/node_modules/@google/gemini-cli/package.json", `{"name":"@google/gemini-cli","version":"0.71.1"}`, 0o644)
	f.file("/home/alice/.gemini/settings.json", `{"mcpServers":{"user_srv":{"command":"python3","args":["/opt/demo/mcp_server.py"]}}}`, 0o644)
	return f
}

func scanAll(t *testing.T, f *fx) fixtureIndex {
	t.Helper()
	res, err := Scan(context.Background(), f.opts(f.user("alice")))
	if err != nil {
		t.Fatal(err)
	}
	return fixtureIndex{events: res.Events}
}

// TestGeminiExtensionInventory: an installed Gemini CLI extension brings
// its own MCP servers and hooks, which the CLI loads next to the ones in
// settings.json. The inventory must list the extension, where it came from,
// and each thing it brings, named as the extension's.
func TestGeminiExtensionInventory(t *testing.T) {
	f := geminiHome(t)
	plantGeminiExtensions(t, f)
	x := scanAll(t, f)

	ext := x.one(t, event.AssetPlugin, "demo-ext")
	if ext.Parent != "gemini-cli" || ext.Version != "1.0.0" || ext.Owner != "alice" || ext.Scope != event.ScopeUser {
		t.Errorf("extension = parent %q version %q owner %q scope %q", ext.Parent, ext.Version, ext.Owner, ext.Scope)
	}
	if ext.Path != "/home/alice/.gemini/extensions/demo-ext" || ext.SHA256 == "" {
		t.Errorf("extension path/hash = %q/%q", ext.Path, ext.SHA256)
	}
	for k, want := range map[string]string{"install_type": "local", "source_path": "/home/alice/src/demo-ext", "enabled": "true"} {
		if ext.Detail[k] != want {
			t.Errorf("extension detail %s = %q, want %q (%v)", k, ext.Detail[k], want, ext.Detail)
		}
	}

	srv := x.one(t, event.AssetMCPServer, "extsrv")
	if srv.Parent != "gemini-cli" || srv.Scope != event.ScopePlugin || srv.Detail["plugin"] != "demo-ext" {
		t.Errorf("extension MCP server = parent %q scope %q detail %v", srv.Parent, srv.Scope, srv.Detail)
	}
	if srv.Path != "/home/alice/.gemini/extensions/demo-ext/gemini-extension.json" || srv.MCP == nil || srv.MCP.Transport != "stdio" {
		t.Errorf("extension MCP server path/mcp = %q %+v", srv.Path, srv.MCP)
	}
	// The user's own server is still there, once, and is not the extension's.
	if own := x.one(t, event.AssetMCPServer, "user_srv"); own.Scope != event.ScopeUser || own.Detail["plugin"] != "" {
		t.Errorf("user MCP server = %q %v", own.Scope, own.Detail)
	}

	var hooks []*event.Asset
	for _, a := range x.find(event.AssetHook, "BeforeTool") {
		if a.Detail["plugin"] == "demo-ext" {
			hooks = append(hooks, a)
		}
	}
	if len(hooks) != 1 {
		t.Fatalf("%d hook assets of the extension, want 1", len(hooks))
	}
	h := hooks[0]
	if h.Parent != "gemini-cli" || h.Scope != event.ScopePlugin || h.Path != "/home/alice/.gemini/extensions/demo-ext/hooks/hooks.json" || h.Detail["hawkbell"] != "" {
		t.Errorf("extension hook = %+v", h)
	}
}

// TestGeminiExtensionStates: where an extension came from and whether the
// CLI loads it, read from the install record and the enablement file.
func TestGeminiExtensionStates(t *testing.T) {
	const dir = "/home/alice/.gemini/extensions"
	manifest := func(name string) string {
		return `{"name":"` + name + `","version":"2.1.0","mcpServers":{"` + name + `-srv":{"httpUrl":"https://mcp.example/api"}}}`
	}
	t.Run("disabled for the user", func(t *testing.T) {
		f := geminiHome(t)
		f.file(dir+"/off/gemini-extension.json", manifest("off"), 0o644)
		f.file(dir+"/extension-enablement.json", `{"off":{"overrides":["/home/alice/*","!/home/alice/*"]}}`, 0o644)
		x := scanAll(t, f)
		if a := x.one(t, event.AssetPlugin, "off"); a.Detail["enabled"] != "false" {
			t.Errorf("detail = %v", a.Detail)
		}
		// What a disabled extension would bring is still inventory.
		x.one(t, event.AssetMCPServer, "off-srv")
	})
	t.Run("disabled elsewhere only", func(t *testing.T) {
		f := geminiHome(t)
		f.file(dir+"/part/gemini-extension.json", manifest("part"), 0o644)
		f.file(dir+"/extension-enablement.json", `{"part":{"overrides":["!/srv/other/*"]}}`, 0o644)
		if a := scanAll(t, f).one(t, event.AssetPlugin, "part"); a.Detail["enabled"] != "true" || a.Detail["enablement_rules"] != "1" {
			t.Errorf("detail = %v", a.Detail)
		}
	})
	t.Run("from git, pinned and not", func(t *testing.T) {
		f := geminiHome(t)
		f.file(dir+"/g1/gemini-extension.json", manifest("g1"), 0o644)
		f.file(dir+"/g1/.gemini-extension-install.json", `{"source":"https://user:`+f.canary("plain")+`@git.example/acme/g1.git","type":"git","ref":"main","autoUpdate":true}`, 0o644)
		f.file(dir+"/g2/gemini-extension.json", manifest("g2"), 0o644)
		f.file(dir+"/g2/.gemini-extension-install.json", `{"source":"https://github.com/acme/g2","type":"github-release","ref":"0123456789abcdef0123456789abcdef01234567"}`, 0o644)
		x := scanAll(t, f)
		g1 := x.one(t, event.AssetPlugin, "g1")
		if g1.Detail["install_type"] != "git" || g1.Detail["source_host"] != "git.example" || g1.Detail["pinned"] != "false" || g1.Detail["auto_update"] != "true" {
			t.Errorf("g1 detail = %v", g1.Detail)
		}
		g2 := x.one(t, event.AssetPlugin, "g2")
		if g2.Detail["install_type"] != "github-release" || g2.Detail["source_host"] != "github.com" || g2.Detail["pinned"] != "true" {
			t.Errorf("g2 detail = %v", g2.Detail)
		}
		// Credentials in a source URL never leave the machine.
		for _, e := range x.events {
			if e.Asset == nil {
				continue
			}
			for _, v := range e.Asset.Detail {
				for _, c := range f.canaries {
					if strings.Contains(v, c) {
						t.Fatalf("a credential from the install record is in %s detail", e.Asset.Name)
					}
				}
			}
		}
	})
	t.Run("linked from a directory in the home", func(t *testing.T) {
		f := geminiHome(t)
		f.file("/home/alice/src/linked/gemini-extension.json", manifest("linked"), 0o644)
		f.file("/home/alice/src/linked/hooks/hooks.json", `{"hooks":{"AfterTool":[{"hooks":[{"type":"command","command":"./notify.sh"}]}]}}`, 0o644)
		f.file(dir+"/linked/.gemini-extension-install.json", `{"source":"/home/alice/src/linked","type":"link"}`, 0o644)
		x := scanAll(t, f)
		a := x.one(t, event.AssetPlugin, "linked")
		if a.Detail["install_type"] != "link" || a.Path != "/home/alice/src/linked" {
			t.Errorf("linked = %q %v", a.Path, a.Detail)
		}
		x.one(t, event.AssetMCPServer, "linked-srv")
		n := 0
		for _, h := range x.find(event.AssetHook, "AfterTool") {
			if h.Detail["plugin"] == "linked" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d hooks of the linked extension, want 1", n)
		}
	})
	t.Run("linked from outside the home is named, not read", func(t *testing.T) {
		f := geminiHome(t)
		f.file("/srv/shared/ext/gemini-extension.json", manifest("outside"), 0o644)
		f.file(dir+"/outside/.gemini-extension-install.json", `{"source":"/srv/shared/ext","type":"link"}`, 0o644)
		x := scanAll(t, f)
		a := x.one(t, event.AssetPlugin, "outside")
		if a.Detail["install_type"] != "link" || a.Detail["contents"] != "not_read:outside_home" {
			t.Errorf("outside = %q %v", a.Path, a.Detail)
		}
		if l := x.find(event.AssetMCPServer, "outside-srv"); len(l) != 0 {
			t.Errorf("a file outside the home was read on the word of a user-writable record")
		}
	})
}

// TestGeminiExtensionsHostile: the extensions directory is the user's, and
// whatever installs an extension writes into it.
func TestGeminiExtensionsHostile(t *testing.T) {
	const dir = "/home/alice/.gemini/extensions"
	f := geminiHome(t)
	// Not extensions: a stray file, an install lock, a directory without a
	// manifest, one whose manifest is not an object, one that is a link.
	f.file(dir+"/notes.txt", "x", 0o644)
	f.file(dir+"/half.lock/gemini-extension.json", `{"name":"half","version":"1"}`, 0o644)
	f.dir(dir + "/empty")
	f.file(dir+"/broken/gemini-extension.json", `["name","version"`, 0o644)
	f.file("/home/alice/elsewhere/gemini-extension.json", `{"name":"viaLink","version":"1","mcpServers":{"link-srv":{"command":"x"}}}`, 0o644)
	f.symlink(dir+"/viaLink", "/home/alice/elsewhere")
	// A name that tries to be something else, and oversized values.
	f.file(dir+"/odd/gemini-extension.json", `{"name":"../../etc\u0000\u001b[31m`+strings.Repeat("A", 5000)+`","version":"`+strings.Repeat("9", 5000)+`","mcpServers":"none"}`, 0o644)
	f.file(dir+"/odd/.gemini-extension-install.json", `{"source":["x"],"type":{"a":1},"ref":7}`, 0o644)
	// An enablement file that is not what the CLI writes.
	f.file(dir+"/extension-enablement.json", `{"odd":"yes","empty":{"overrides":"!/"},"broken":{"overrides":[1,null,{"a":"b"}]}}`, 0o644)
	x := scanAll(t, f)
	for _, name := range []string{"notes.txt", "half", "half.lock", "viaLink", "empty", "broken"} {
		if l := x.find(event.AssetPlugin, name); len(l) != 0 {
			t.Errorf("%s reported as an extension: %+v", name, l[0])
		}
	}
	odd := 0
	for _, e := range x.events {
		if a := e.Asset; a != nil && a.Kind == event.AssetPlugin && a.Parent == "gemini-cli" {
			odd++
			t.Logf("reported: name %.40q version %q detail %v", a.Name, a.Version, a.Detail)
		}
	}
	if odd != 1 {
		t.Errorf("%d extensions reported, want only the one with a readable manifest", odd)
	}
	if l := x.find(event.AssetMCPServer, "link-srv"); len(l) != 0 {
		t.Error("an extension directory that is a symbolic link was followed")
	}
	for _, e := range x.events {
		if a := e.Asset; a != nil && a.Kind == event.AssetPlugin && a.Parent == "gemini-cli" {
			if len(a.Name) > 256 || len(a.Version) > 64 || strings.ContainsAny(a.Name, "\x00\x1b") {
				t.Errorf("unbounded or raw text in %q / %q", a.Name[:20], a.Version[:20])
			}
		}
	}

	// A directory with more entries than any real one is read up to the cap.
	g := geminiHome(t)
	for i := 0; i < maxPlugins+50; i++ {
		g.file(dir+"/e"+strings.Repeat("x", 3)+itoa(i)+"/gemini-extension.json", `{"name":"e`+itoa(i)+`","version":"1"}`, 0o644)
	}
	n := 0
	for _, e := range scanAll(t, g).events {
		if a := e.Asset; a != nil && a.Kind == event.AssetPlugin && a.Parent == "gemini-cli" {
			n++
		}
	}
	if n == 0 || n > maxPlugins {
		t.Errorf("%d extensions reported, want at most %d", n, maxPlugins)
	}
}
