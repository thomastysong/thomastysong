//go:build linux || darwin

package discovery

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// The [hooks] block `hawkbell hooks install --scope managed` writes into
// Codex's requirements.toml, and an [otel] table as an administrator sets
// it machine-wide.
const (
	codexManagedHooks = "[hooks]\n[[hooks.PreToolUse]]\nmatcher = \".*\"\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"/usr/local/bin/hawkbell hook --agent codex\"\n"
	codexOTel         = "[otel]\nexporter = \"otlp-http\"\n"
)

// TestCodexOTelScopeOwners: Codex's machine-wide files (/etc/codex/
// config.toml, requirements.toml, managed_config.toml) belong to root, not
// to the user being scanned. The native OTel check must read them as the
// rest of the scan does (no owner check, ownership is posture), so a
// privileged scan neither counts them as denied nor misses an [otel] table
// set there. A user-scope config.toml stays subject to the owner rule.
//
// The gate is forced privileged so the owner rule applies without root:
// the fixture's files belong to the test's uid (the stand-in for root) and
// the scanned user has another uid.
func TestCodexOTelScopeOwners(t *testing.T) {
	type file struct{ path, body string }
	cases := []struct {
		name       string
		self       bool // the user owns every fixture file (uid of the test)
		env        map[string]string
		files      []file
		want       string
		wantDenied bool
	}{
		{
			name:  "managed hooks hawkbell writes",
			files: []file{{"/etc/codex/requirements.toml", codexManagedHooks}},
			want:  otelDisabled,
		},
		{
			name: "otel set machine-wide in the system config",
			files: []file{
				{"/etc/codex/requirements.toml", codexManagedHooks},
				{"/etc/codex/config.toml", codexOTel},
			},
			want: otelEnabled,
		},
		{
			name:  "otel in the managed config",
			files: []file{{"/etc/codex/managed_config.toml", codexOTel}},
			want:  otelEnabled,
		},
		{
			name:  "nothing machine-wide",
			files: []file{{"/home/alice/.codex/config.toml", "model = \"gpt-5\"\n"}},
			self:  true,
			want:  otelDisabled,
		},
		{
			name:  "otel in the user's own config",
			files: []file{{"/home/alice/.codex/config.toml", codexOTel}},
			self:  true,
			want:  otelEnabled,
		},
		{
			// The user-scope file of a relocated CODEX_HOME outside the
			// home must belong to the user: another account's file there
			// is refused and its [otel] table is not believed.
			name:       "relocated user config owned by another account",
			env:        map[string]string{"CODEX_HOME": "/srv/codex-alice"},
			files:      []file{{"/srv/codex-alice/config.toml", codexOTel}},
			want:       otelDisabled,
			wantDenied: true,
		},
		{
			name:  "relocated user config owned by the user",
			env:   map[string]string{"CODEX_HOME": "/srv/codex-alice"},
			files: []file{{"/srv/codex-alice/config.toml", codexOTel}},
			self:  true,
			want:  otelEnabled,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.dir("/home/alice")
			f.file("/usr/local/lib/node_modules/@openai/codex/package.json", `{"name":"@openai/codex","version":"0.172.0"}`, 0o644)
			for _, x := range tc.files {
				f.file(x.path, x.body, 0o644)
			}
			alice := f.user("alice")
			if !tc.self {
				alice.UID = otherUID(f.uid)
			}
			o := f.opts(alice)
			if tc.env != nil {
				o.Env = func(platform.UserHome) map[string]string { return tc.env }
			}
			s, cancel, err := newScanner(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			defer s.g.close()
			s.g.priv = true
			i, ok := s.byID["codex"]
			if !ok {
				t.Fatal("codex is not in the catalog")
			}
			got := s.nativeOTel(&s.products[i], s.userCtx(alice))
			if got != tc.want {
				t.Errorf("native_otel = %s, want %s", got, tc.want)
			}
			led := s.led.snapshot()
			if tc.wantDenied != (led.Denied > 0) {
				t.Errorf("denied = %d, want denials: %v (notes %q)", led.Denied, tc.wantDenied, led.Notes)
			}
			for _, n := range led.Notes {
				if strings.Contains(n, "/etc/codex/") {
					t.Errorf("a machine-wide Codex file was refused: %q", n)
				}
			}
		})
	}
}

// TestCodexOTelScopeOwnersScan runs the whole scan as root over a root
// with a real account: hawkbell's own managed requirements.toml and a
// machine-wide [otel] table leave the scan complete (nothing denied) and
// the agent's native_otel enabled; a ~/.codex/config.toml owned by
// another account is still refused.
func TestCodexOTelScopeOwnersScan(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create files owned by several accounts")
	}
	for _, tc := range []struct {
		name       string
		system     string // body of /etc/codex/config.toml, "" for none
		user       string // body of ~/.codex/config.toml
		userUID    int
		want       string
		wantDenied bool
	}{
		{name: "managed hooks only", user: "model = \"x\"\n", userUID: 1000, want: otelDisabled},
		{name: "otel machine-wide", system: codexOTel, user: "model = \"x\"\n", userUID: 1000, want: otelEnabled},
		{name: "otel in the user's own config", user: codexOTel, userUID: 1000, want: otelEnabled},
		{name: "user config planted by another account", user: codexOTel, userUID: 1001, want: otelDisabled, wantDenied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			h := "/home/dev"
			f.file("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\ndev:x:1000:1000::/home/dev:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n", 0o644)
			f.file("/etc/group", "root:x:0:\ndev:x:1000:\nbob:x:1001:\n", 0o644)
			f.file("/usr/local/lib/node_modules/@openai/codex/package.json", `{"name":"@openai/codex","version":"0.172.0"}`, 0o644)
			f.file("/etc/codex/requirements.toml", codexManagedHooks, 0o644)
			if tc.system != "" {
				f.file("/etc/codex/config.toml", tc.system, 0o644)
			}
			f.file(h+"/.codex/config.toml", tc.user, 0o644)
			for _, p := range []string{h, h + "/.codex"} {
				if err := os.Lchown(f.real(p), 1000, 1000); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Lchown(f.real(h+"/.codex/config.toml"), tc.userUID, tc.userUID); err != nil {
				t.Fatal(err)
			}
			o := f.opts(platform.UserHome{Name: "dev", UID: "1000", Home: h})
			o.adminUID = "0"
			res, err := Scan(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range res.Ledger.Notes {
				if strings.Contains(n, "/etc/codex/") {
					t.Errorf("a machine-wide Codex file was refused: %q", n)
				}
			}
			if tc.wantDenied != (res.Ledger.Denied > 0) {
				t.Errorf("denied = %d, want denials: %v (notes %q)", res.Ledger.Denied, tc.wantDenied, res.Ledger.Notes)
			}
			a := fixtureIndex{events: res.Events}.one(t, event.AssetAgent, "codex")
			if a.Telemetry == nil || a.Telemetry.NativeOTel != tc.want {
				t.Errorf("telemetry = %+v, want native_otel %s", a.Telemetry, tc.want)
			}
		})
	}
}

// otherUID is a uid that is not uid.
func otherUID(uid string) string {
	if uid == "4242" {
		return "4243"
	}
	return "4242"
}
