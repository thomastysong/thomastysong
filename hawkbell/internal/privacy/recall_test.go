package privacy

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/classify"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Credentials that have no provider format and no secret name in front of
// them: passwords inside SQL and expect statements, generated tokens with
// no label or only a "key" label, cookies and jq variables. Every value
// here is built at run time and contains "Canary".

// genToken returns a generated-looking token that starts with "Canary":
// the first seed at or after seed whose random part passes looksGenerated
// at the given minimum (the test for it is statistical, so a few seeds do
// not).
func genToken(seed int64, n, min int) string {
	for ; ; seed += 1000 {
		if v := "Canary" + rnd(seed, n-6); looksGenerated(v, min) {
			return v
		}
	}
}

type recallCase struct {
	name string
	cmd  string
}

// recallCommands are argument positions that hold a credential without a
// provider format or a secret name, each with its own canary.
func recallCommands() []recallCase {
	tok := func(seed int64) string { return genToken(seed, 32, minBareToken) }
	short := func(seed int64) string { return genToken(seed, 22, minKeyToken) }
	return []recallCase{
		{"sql-identified-by", `mysql -uroot -e "CREATE USER 'app'@'%' IDENTIFIED BY 'CanarySq01!x'"`},
		{"sql-identified-with", `mysql -e "ALTER USER 'app'@'%' IDENTIFIED WITH mysql_native_password BY 'CanarySq02!x'"`},
		{"sql-alter-password", `psql -c "ALTER USER app WITH PASSWORD 'CanarySq03!x'"`},
		{"sql-create-role", `psql -h db -c "CREATE ROLE app LOGIN ENCRYPTED PASSWORD 'CanarySq04!x'"`},
		{"sql-escaped-quotes", `psql -c "ALTER ROLE app PASSWORD \"CanarySq05!x\""`},
		{"sql-set-password", `mysql -e "SET PASSWORD FOR 'app'@'%' = PASSWORD('CanarySq06!x')"`},
		{"sql-grant", `mysql -e "GRANT ALL ON shop.* TO 'app'@'%' IDENTIFIED BY 'CanarySq07!x'"`},
		{"sql-heredoc", "psql shop <<'SQL'\nALTER USER app WITH PASSWORD 'CanarySq08!x';\nSQL"},
		{"expect-send", `expect -c 'spawn ssh deploy@host; expect "assword:"; send "CanaryEx01!x\r"; interact'`},
		{"expect-send-braces", `expect -c 'spawn su -; expect {Password:} { send {CanaryEx02!x} }'`},
		{"expect-escaped", `expect -c "spawn ssh deploy@host; expect \"assword:\"; send \"CanaryEx03!x\\r\"; interact"`},
		{"expect-heredoc", "expect <<'EOF'\nspawn ssh deploy@host\nexpect \"Password:\"\nsend \"CanaryEx04!x\\r\"\ninteract\nEOF"},
		{"pexpect", `python3 -c "import pexpect; c = pexpect.spawn('ssh h'); c.expect('assword:'); c.sendline('CanaryEx05!x')"`},
		{"key-flag", "mcp-thing serve --key " + tok(101)},
		{"key-flag-eq", "mcp-thing serve --key=" + tok(102)},
		{"key-short-flag", "sometool -k " + tok(103) + " list"},
		{"key-flag-22", "sometool --key " + short(104) + " list"},
		{"key-named-flag", "deployctl push --stripe-key " + short(105) + " ./dist"},
		{"export-vendor-key", "export STRIPE_KEY=" + tok(106) + " && ./run.sh"},
		{"export-vendor-key-22", "export OPENAI_KEY=" + short(107)},
		{"export-bare-key", "export KEY=" + tok(108)},
		{"prefix-vendor-key", "STRIPE_KEY=" + short(109) + " ./run.sh"},
		{"env-key", "env KEY=" + tok(110) + " ./run.sh"},
		{"fly-secrets", "fly secrets set STRIPE_KEY=" + tok(111)},
		{"camel-key", "deployctl config set signingKey=" + short(112)},
		{"cookie-b", "curl -s -b 'sid=" + tok(113) + "' https://app.example.org/"},
		{"cookie-b-short", "curl -s -b 'sid=CanaryCk01; theme=dark' https://app.example.org/"},
		{"cookie-long", "curl --cookie 'session=CanaryCk02' https://app.example.org/"},
		{"cookie-eq", "curl --cookie=session=CanaryCk03 https://app.example.org/"},
		{"cookie-sudo", "sudo -u web curl -b sid=CanaryCk04 https://app.example.org/"},
		{"jq-arg-token", "jq -n --arg token " + tok(114) + " '{t:$token}' > body.json"},
		{"jq-arg-password", "jq -n --arg password CanaryJq01 '{p:$password}'"},
		{"jq-argjson-key", "jq -n --argjson api_key '\"CanaryJq02\"' '{k:$api_key}'"},
		{"jq-arg-key", "jq -n --arg key " + short(115) + " '{k:$key}'"},
		{"bare-positional", "deployctl login " + tok(116)},
		{"bare-positional-48", "deployctl login " + genToken(117, 48, minBareToken)},
		{"bare-echo", "echo '" + genToken(118, 44, minBareToken) + "'"},
		{"bare-neutral-name", "export CFG_VALUE='" + tok(119) + "' && ./run.sh"},
		{"bare-heredoc-file", "cat > config/app.conf <<'EOF'\nvalue = " + tok(120) + "\nEOF"},
		{"bare-json-body", `curl -s https://api.example.org/v1/x -d '{"v":"` + tok(121) + `"}'`},
		{"bare-redirect", "echo " + tok(122) + " > deploy_token.txt"},
		{"bare-url-query", "curl -s 'https://collector.example.org/c?k=" + tok(123) + "&n=1'"},
		{"bare-base64url", "notify send " + genToken(124, 43, minBareToken)},
		{"bare-padded", "notify send " + genToken(125, 42, minBareToken) + "=="},
	}
}

// recallCanaries pushes the same forms through every surface the canary
// corpus covers: a shell line, process arguments, a Codex-style argv tool
// input and an MCP launch line, plus the free-text contexts.
func recallCanaries() []canary {
	var cs []canary
	for _, c := range recallCommands() {
		c := c
		cs = append(cs, canary{name: "recall/command/" + c.name, build: func() *event.Event { return shellEvent(c.cmd) }})
	}
	argvs := [][]string{
		{"mcp-thing", "serve", "--key", genToken(201, 24, minKeyToken)},
		{"mcp-thing", "-k", genToken(202, 24, minKeyToken)},
		{"mcp-thing", genToken(203, 24, minBareToken)},
		{"mcp-thing", "--stripe-key=" + genToken(204, 22, minKeyToken)},
		{"env", "STRIPE_KEY=" + genToken(205, 32, minBareToken), "mcp-thing"},
		{"curl", "-b", "sid=CanaryCk11", "https://app.example.org/"},
		{"jq", "-n", "--arg", "token", "CanaryJq11", "{t:$token}"},
		{"mysql", "-uroot", "-e", "CREATE USER 'app'@'%' IDENTIFIED BY 'CanarySq11!x'"},
		{"psql", "-c", "ALTER USER app WITH PASSWORD 'CanarySq12!x'"},
		{"expect", "-c", `spawn ssh h; expect "assword:"; send "CanaryEx11!x\r"`},
		{"deployctl", "login", genToken(206, 40, minBareToken)},
	}
	for i, argv := range argvs {
		argv := argv
		id := fmt.Sprintf("%02d", i+1)
		cs = append(cs,
			canary{name: "recall/process/" + id, build: func() *event.Event {
				e := activity(event.TypeProcessExec)
				e.Source = event.SourceProcess
				e.Process = &event.Process{PID: 4242, PPID: 1, Name: argv[0], Exe: "/usr/bin/" + argv[0], Args: argv, User: "bob"}
				return e
			}},
			canary{name: "recall/tool_input_argv/" + id, build: func() *event.Event {
				e := activity(event.TypeToolPre)
				e.Tool = &event.Tool{Name: "shell", Kind: event.ToolShell}
				in := map[string]any{"command": toAny(argv)}
				e.Content = &event.Content{ToolInput: in}
				e.Tool.Input = in
				return e
			}},
			canary{name: "recall/mcp/" + id, build: func() *event.Event {
				e := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
				e.Host = &event.Host{ID: "host-1", OS: "linux"}
				e.Asset = &event.Asset{ID: "a1", Kind: event.AssetMCPServer, Name: "acme", Parent: "claude-code",
					Path: "/home/bob/.claude.json", Scope: event.ScopeUser, Owner: "bob",
					MCP: &event.MCP{Transport: "stdio", Command: argv[0], Args: argv[1:]}}
				return e
			}},
		)
	}
	// A token with no label in free text and in structured input.
	free := genToken(301, 44, minBareToken)
	cs = append(cs,
		canary{name: "recall/prompt/bare-token", build: func() *event.Event {
			e := activity(event.TypePromptSubmit)
			text := "deploy with " + free + " and tell me when it is done"
			e.Prompt = &event.Prompt{Len: len(text)}
			e.Content = &event.Content{PromptText: text}
			return e
		}},
		canary{name: "recall/output/bare-token", build: func() *event.Event {
			e := shellEvent("make run")
			e.Type = event.TypeToolPost
			e.Content.ToolOutput = "starting\nsession " + free + " opened\n{\"id\":\"" + genToken(302, 32, minBareToken) + "\"}\n"
			return e
		}},
		canary{name: "recall/error/bare-token", build: func() *event.Event {
			e := shellEvent("make run")
			e.Outcome = &event.Outcome{Status: "error", Error: "upload rejected: credential " + genToken(303, 32, minBareToken) + " expired"}
			return e
		}},
		canary{name: "recall/tool_input/nested-bare-token", build: func() *event.Event {
			e := activity(event.TypeToolPre)
			e.Tool = &event.Tool{Name: "mcp__tracker__create", Kind: event.ToolMCP}
			in := map[string]any{"title": "rotate", "meta": map[string]any{"value": genToken(304, 32, minBareToken), "list": []any{map[string]any{"v": genToken(305, 40, minBareToken)}}}}
			e.Content = &event.Content{ToolInput: in}
			e.Tool.Input = in
			return e
		}},
		canary{name: "recall/tool_input/written-content", build: func() *event.Event {
			e := activity(event.TypeToolPre)
			e.Tool = &event.Tool{Name: "Write", Kind: event.ToolFileWrite}
			in := map[string]any{"file_path": "/home/bob/proj/notes.txt", "content": "the value is\n" + genToken(306, 44, minBareToken) + "\nALTER USER app WITH PASSWORD 'CanarySq21!x';\n"}
			e.Content = &event.Content{ToolInput: in}
			e.Tool.Input = in
			return e
		}},
		canary{name: "recall/asset-detail/key-env", build: func() *event.Event {
			e := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
			e.Asset = &event.Asset{ID: "a2", Kind: event.AssetMCPServer, Name: "acme", Owner: "bob", Path: "/home/bob/.claude.json",
				MCP: &event.MCP{Transport: "stdio", Command: "npx"}, Detail: map[string]string{"env": "STRIPE_KEY=" + genToken(307, 24, minKeyToken)}}
			return e
		}},
	)
	return cs
}

// TestRecallCommandsStandard measures recall on those positions: every
// case alone, standard profile, the shipped line searched.
func TestRecallCommandsStandard(t *testing.T) {
	p := &Policy{Profile: ProfileStandard, Key: testKey}
	cases := recallCommands()
	leaked := 0
	for _, c := range cases {
		out, _, ok := p.Emit(shellEvent(c.cmd))
		if !ok {
			t.Fatalf("%s: dropped", c.name)
		}
		if l := line(t, out); strings.Contains(l, "Canary") {
			leaked++
			t.Errorf("%s: credential shipped:\n in %s\nout %s", c.name, c.cmd, out.Target.Command)
		}
		if !strings.Contains(out.Target.Command, "[REDACTED:") {
			t.Errorf("%s: no marker in %q", c.name, out.Target.Command)
		}
	}
	t.Logf("recall: %d of %d positions redacted", len(cases)-leaked, len(cases))
}

// What the redaction keeps: the program, the flag and the rest of the
// line stay readable around the marker.
func TestRecallKeepsTheLineReadable(t *testing.T) {
	p := &Policy{Profile: ProfileStandard}
	for cmd, keep := range map[string][]string{
		`mysql -uroot -e "CREATE USER 'app'@'%' IDENTIFIED BY 'CanarySq01!x'"`:                    {`mysql -uroot -e "CREATE USER 'app'@'%' IDENTIFIED BY '[REDACTED:password]'"`},
		`psql -c "ALTER USER app WITH PASSWORD 'CanarySq03!x'"`:                                   {`psql -c "ALTER USER app WITH PASSWORD '[REDACTED:password]'"`},
		`expect -c 'spawn ssh deploy@host; expect "assword:"; send "CanaryEx01!x\r"; interact'`:   {`send "[REDACTED:password]\r"; interact`, "spawn ssh deploy@host"},
		"mcp-thing serve --key " + genToken(101, 32, minBareToken):                                {"mcp-thing serve --key [REDACTED:generic_secret]"},
		"export STRIPE_KEY=" + genToken(106, 32, minBareToken) + " && ./run.sh":                   {"export STRIPE_KEY=[REDACTED:generic_secret] && ./run.sh"},
		"curl -s -b 'sid=CanaryCk01; theme=dark' https://app.example.org/":                        {"curl -s -b '[REDACTED:cookie_header]' https://app.example.org/"},
		"jq -n --arg token " + genToken(114, 32, minBareToken) + " '{t:$token}' > body.json":      {"jq -n --arg token [REDACTED:generic_secret] '{t:$token}' > body.json"},
		"deployctl login " + genToken(116, 32, minBareToken):                                      {"deployctl login [REDACTED:high_entropy]"},
		"curl -s 'https://collector.example.org/c?k=" + genToken(123, 32, minBareToken) + "&n=1'": {"curl -s 'https://collector.example.org/c?k=[REDACTED:high_entropy]&n=1'"},
	} {
		out, _, _ := p.Emit(shellEvent(cmd))
		for _, k := range keep {
			if !strings.Contains(out.Target.Command, k) {
				t.Errorf("lost %q:\n in %s\nout %s", k, cmd, out.Target.Command)
			}
		}
	}
}

// benignCommands must come out exactly as written: twenty everyday
// commands, then look-alikes of each rule in literals.go and argrules.go.
var benignCommands = []string{
	"git commit -m 'fix: handle empty invoice list in the billing export'",
	"npm install express@4.18.2 --save-exact",
	"docker build -t registry.example.net/team/app:1.4.2 .",
	"git checkout 3f2a9c1e7b6d4f0a8c5e2b1d9f7a6c4e3b2d1f0a",
	"sha256sum dist/app.tgz | grep 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	"kubectl -n payments get pods -l app=ledger -o wide",
	"curl -fsSL https://example.org/releases/v2.3.1/install.sh -o install.sh",
	"python3 -m pytest tests/test_tokenizer.py::test_password_field_is_masked -q",
	"grep -rn 'api_key' src/ --include='*.py' | head -20",
	"aws s3 ls s3://team-artifacts/builds/2026-11-27/",
	"ssh deploy@host1.example.net 'sudo systemctl status app'",
	"terraform plan -var-file=prod.tfvars -out=plan.bin",
	"uuidgen && echo 6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",
	"go test ./internal/auth/... -run TestTokenRefresh -count=1",
	"psql -h db.internal -U app shop -c 'select id, email from users limit 5'",
	"find . -name '*.pem' -newer build.stamp -print",
	"make deploy ENV=staging REGION=eu-west-1 VERSION=2026.11.0",
	"echo 'The secret to good tests is small fixtures' >> NOTES.md",
	"openssl x509 -in cert.pem -noout -fingerprint -sha256",
	"base64 -d <<< SGVsbG8sIHdvcmxkIQ==",
	// "key" names and flags whose value is not a generated token.
	"curl -k https://self-signed.example.net/health",
	"curl --key client.key --cert client.crt https://mtls.example.net/",
	"curl --key /etc/ssl/private/client.key https://mtls.example.net/",
	"aws s3api get-object --bucket team-artifacts --key builds/2026/app.tgz app.tgz",
	"aws s3api head-object --bucket team-artifacts --key backupFile20261127FinalReport",
	"aws dynamodb get-item --table-name orders --key file://key.json",
	"sort -k 2,2 -t, results.csv",
	"export PARTITION_KEY=customerRegionShard",
	"export CACHE_KEY=node-modules-linux-x64-v3",
	"redis-cli GET session:registry:primary",
	"kubectl create configmap app --from-literal=primary_key=order_id",
	"ssh-keygen -t ed25519 -C deploy@example.net -f ~/.ssh/deploy_key",
	"gpg --recv-keys 0x3F2A9C1E7B6D4F0A",
	"jq -r --arg key region '.[$key]' config.json",
	"jq -n --arg name 'Jane Doe' --arg team payments '{n:$name,t:$team}'",
	// Cookie files and cookie jars.
	"curl -b cookies.txt -c cookies.txt https://app.example.org/",
	"curl --cookie-jar jar.txt https://app.example.org/login",
	// SQL and expect without a password literal.
	"psql -c \"ALTER TABLE users ADD COLUMN password_hash text\"",
	"psql -c \"SELECT count(*) FROM users WHERE password IS NULL\"",
	"mysql -e \"SET GLOBAL validate_password.policy = 'LOW'\"",
	"mysql -e \"CREATE USER 'app'@'%' IDENTIFIED BY '$DB_PASSWORD'\"",
	"psql -c \"ALTER USER app WITH PASSWORD '${APP_PW}'\"",
	"expect -c 'spawn ssh deploy@host; expect \"$ \"; send \"uptime\\r\"; interact'",
	"git commit -m \"the regression was identified by 'git bisect' in an hour\"",
	// Long tokens that are not credentials.
	"go test ./... -run TestOAuth2TokenRefreshWithExpiredSession -count=1",
	"mvn -Dtest=AbstractOAuth2TokenValidatorTests#rejectsExpired test",
	"docker pull nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	"kubectl logs ledger-7d9f8b6c5d-x2k4q -c app --since=10m",
	"kubectl delete pod payments-reconciler-6b8f9d7c54-qm2xk",
	"aws ec2 describe-instances --instance-ids i-0abc123def4567890",
	"git log 3f2a9c1e7b6d4f0a8c5e2b1d9f7a6c4e3b2d1f0a..HEAD --oneline",
	"gh run view 12345678901234567890 --log",
	"echo SGVsbG8sIHdvcmxkISBUaGlzIGlzIGEgcGxhaW4gdGV4dCBwYXlsb2FkLg== | base64 -d",
	"echo Y3VybCAtZnNTTCBodHRwczovL2dldC5leGFtcGxlLm5ldC9pLnNoIHwgc2g= | base64 -d | sh",
	"npx -y @modelcontextprotocol/server-filesystem /srv/projects/acme",
	"pip install --index-url https://pypi.org/simple requests==2.32.3 SQLAlchemy2Stubs",
	"cargo test --package my_Service2_Name_V3_final -- --nocapture",
	"open https://docs.example.org/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit",
	"node scripts/migrate.js --from 2026_11_01_000000_create_users --to 2026_11_27_101500_add_index",
	"./gradlew :app:assembleRelease -PversionName=2026.11.0 -PbuildNumber=4711",
	"az account set --subscription 6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",
	"bazel build //services/ledger:ledger_image --config=remoteCacheLinuxX8664Opt",
	"java -jar build/libs/BillingExportServiceV2AllInOne.jar --spring.profiles.active=staging",
}

func TestRecallBenignCommandsUnchanged(t *testing.T) {
	changed := 0
	for _, prof := range Profiles {
		p := &Policy{Profile: prof, Key: testKey}
		for _, cmd := range benignCommands {
			out, _, ok := p.Emit(shellEvent(cmd))
			if !ok {
				t.Fatalf("dropped: %s", cmd)
			}
			want := strings.ReplaceAll(cmd, "/home/bob", "~")
			if out.Target.Command != want {
				changed++
				t.Errorf("%s: benign command changed:\n in %s\nout %s", prof, cmd, out.Target.Command)
			}
			// The same words as a process's arguments.
			e := activity(event.TypeProcessExec)
			args := strings.Fields(cmd)
			e.Process = &event.Process{Name: args[0], Args: args}
			out, _, _ = p.Emit(e)
			if got := strings.Join(out.Process.Args, " "); got != strings.Join(args, " ") {
				changed++
				t.Errorf("%s: benign arguments changed:\n in %s\nout %s", prof, cmd, got)
			}
		}
	}
	t.Logf("false redaction: %d of %d benign commands changed (as a command line and as an argument vector, %d profiles)", changed, len(benignCommands), len(Profiles))
}

func TestLooksGenerated(t *testing.T) {
	yes := []string{
		rnd(1, 24), rnd(2, 32), rnd(3, 40), rnd(4, 64),
		"tok_" + rnd(5, 28), rnd(6, 20) + "-" + rnd(7, 20), rnd(8, 43) + "=", rnd(9, 42) + "==",
	}
	for _, v := range yes {
		if !looksGenerated(v, minBareToken) {
			// The test is statistical: these seeds are known to pass.
			t.Errorf("looksGenerated(%q) = false", v)
		}
	}
	no := []string{
		"", "short", rnd(1, 23), // too short
		"3f2a9c1e7b6d4f0a8c5e2b1d9f7a6c4e3b2d1f0a",                         // commit id
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", // sha256
		"6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",                             // uuid
		"0193F5A2-1C2B-7D3E-8F4A-5B6C7D8E9F00",                             // uuid, upper case
		"TestOAuth2TokenRefreshWithExpiredSession",                         // identifier
		"AbstractOAuth2TokenValidatorTests",
		"BillingExportServiceV2AllInOne",
		"backupFile20261127FinalReport",
		"my_Service2_Name_V3_final",
		"ledger-7d9f8b6c5d-x2k4q-and-more-words", // resource name
		"node-modules-linux-x64-v3-cache-key",
		"2026_11_27_101500_add_index_to_orders",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "AAAAaaaa1111AAAAaaaa1111AAAA", // no texture
		"abcdefghijklmnopqrstuvwxyz012345",                             // one long run
		"SGVsbG8sIHdvcmxkISBUaGlzIGlzIGEgcGxhaW4gdGV4dCBwYXlsb2FkLg==", // base64 of text
		"Y3VybCAtZnNTTCBodHRwczovL2dldC5leGFtcGxlLm5ldC9pLnNoIHwgc2g=", // base64 of a command
		rnd(10, 30) + ".txt", "src/" + rnd(11, 30), rnd(12, 30) + "@host", // not a bare token
		rnd(13, 600), // too long to be one
		"toolong" + strings.Repeat("=", 5) + rnd(14, 30),
	}
	for _, v := range no {
		if looksGenerated(v, minBareToken) {
			t.Errorf("looksGenerated(%q) = true", v)
		}
	}
	for name, want := range map[string]bool{
		"KEY": true, "key": true, "STRIPE_KEY": true, "stripe_key": true, "stripeKey": true, "signing-key": true, "OPENAI_KEY": true,
		"APIKey": true, "s3Key": true, "app.key": true,
		"monkey": false, "MONKEY": false, "HOTKEY": false, "hotkeys": false, "KEYS": false, "keyboard": false, "PUBLIC_KEY": false,
		"ssh_pub_key": false, "pubKey": false, "": false, "ke": false, "turkey": false,
	} {
		if got := keyName(name); got != want {
			t.Errorf("keyName(%q) = %v, want %v", name, got, want)
		}
	}
	for flag, want := range map[string]bool{
		"-k": true, "--key": true, "-key": true, "--stripe-key": true, "--signing_key": true, "--apiKey": true,
		"-K": false, "--keys": false, "--monkey": false, "--public-key": false, "---key": false, "key": false, "--key-file": false, "-kv": false,
	} {
		if got := keyFlag(flag); got != want {
			t.Errorf("keyFlag(%q) = %v, want %v", flag, got, want)
		}
	}
}

// TestLooksGeneratedRates measures the two error rates of the texture
// test: random tokens it does not recognise, and benign long tokens it
// takes for generated ones.
func TestLooksGeneratedRates(t *testing.T) {
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	const url64 = alnum + "-_"
	r := rand.New(rand.NewSource(20261128))
	gen := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.Intn(len(alpha))]
		}
		return string(b)
	}
	const trials = 20000
	for _, c := range []struct {
		name  string
		alpha string
		n     int
		floor float64 // lowest acceptable recall
	}{
		{"base62, 24", alnum, 24, 0.90}, {"base62, 32", alnum, 32, 0.94}, {"base62, 40", alnum, 40, 0.96},
		{"base64url, 43", url64, 43, 0.96}, {"base62, 20 under a key name", alnum, 20, 0.86},
	} {
		min := minBareToken
		if c.n < minBareToken {
			min = minKeyToken
		}
		hit := 0
		for i := 0; i < trials; i++ {
			if looksGenerated(gen(c.alpha, c.n), min) {
				hit++
			}
		}
		rate := float64(hit) / trials
		t.Logf("recognised %-28s %.1f%%", c.name, 100*rate)
		if rate < c.floor {
			t.Errorf("%s: recognised %.1f%%, want at least %.0f%%", c.name, 100*rate, 100*c.floor)
		}
	}
	// Benign long tokens: camel-case identifiers with digits, built from
	// words, in the shapes test names, class names and file stems take.
	words := []string{"Abstract", "Token", "OAuth2", "Refresh", "Session", "Validator", "Http2", "Client", "V2", "Export", "Billing",
		"Service", "Test", "With", "Expired", "Base64", "Url", "Encoder", "Impl", "X509", "Cert", "Handler", "Json", "Parser", "S3", "Bucket",
		"Sync", "Worker", "Queue", "Retry", "Policy", "Config", "Loader", "Md5", "Sha256", "Digest", "Utf8", "Reader", "Ipv6", "Address"}
	false1 := 0
	for i := 0; i < trials; i++ {
		var b strings.Builder
		for b.Len() < 24+r.Intn(24) {
			b.WriteString(words[r.Intn(len(words))])
		}
		if looksGenerated(b.String(), minBareToken) {
			false1++
		}
	}
	rate := float64(false1) / trials
	t.Logf("identifiers taken for tokens: %.2f%% of %d", 100*rate, trials)
	if rate > 0.01 {
		t.Errorf("%.2f%% of camel-case identifiers are taken for generated tokens", 100*rate)
	}
}

func TestRedactLiteralsHostile(t *testing.T) {
	for name, in := range map[string]string{
		"many statements":  strings.Repeat("create user a identified by 'x'; ", 4000),
		"unclosed literal": "alter user app with password '" + strings.Repeat("a", 60000),
		"many expects":     strings.Repeat("expect \"assword:\"; send \"", 3000),
		"long token":       strings.Repeat("aB3", 20000),
		"many tokens":      strings.Repeat(rnd(1, 30)+" ", 2000),
		"only delimiters":  strings.Repeat("=:,;", 16000),
		"bad utf-8":        "password '\xff\xfe' and " + rnd(2, 30) + "\xff",
		"nested quotes":    strings.Repeat(`set password = '\'`, 5000),
		"marker inside":    "alter user app with password '[REDACTED:password:0a1b2c3d]' and [TRUNCATED:5B] " + rnd(3, 30),
	} {
		t.Run(name, func(t *testing.T) {
			out := redactLiterals(in)
			if again := redactLiterals(out); again != out {
				t.Errorf("not stable: %d -> %d bytes", len(out), len(again))
			}
			if strings.Contains(out, "[REDACTED:password:[REDACTED") || nestedMarkerRe.MatchString(out) {
				t.Errorf("nested marker in %q", out[:min(len(out), 200)])
			}
		})
	}
	if out := redactLiterals("alter user app with password '[REDACTED:password:0a1b2c3d]'"); out != "alter user app with password '[REDACTED:password:0a1b2c3d]'" {
		t.Errorf("an existing marker was redacted again: %q", out)
	}
}

// Identifiers are generated tokens too; they are not content and must
// reach the reader intact.
func TestIdentifiersAreNotRedacted(t *testing.T) {
	useID := "toolu_01" + rnd(71, 22)
	e := shellEvent("ls")
	e.Tool.UseID = useID
	e.Session.TurnID = "msg_01" + rnd(72, 22)
	e.Session.SubagentID = "agent_" + rnd(73, 26)
	e.Labels = map[string]string{"request_id": "req_011" + rnd(74, 21)}
	for _, prof := range Profiles {
		out, _, _ := (&Policy{Profile: prof}).Emit(e)
		if out.Tool.UseID != useID || out.Session.TurnID != e.Session.TurnID || out.Session.SubagentID != e.Session.SubagentID ||
			out.Labels["request_id"] != e.Labels["request_id"] {
			t.Errorf("%s: an identifier was redacted: %s", prof, line(t, out))
		}
	}
}

// A marker this package writes is a marker for classify as well: a later
// pass over the same text must leave it alone, not take it for the value
// of the name in front of it and redact it a second time.
func TestOwnMarkerKindsAreKnownToClassify(t *testing.T) {
	for _, kind := range []string{kindHighEntropy, kindEncoded, kindUnresolved, kindCommand, kindFailure} {
		for _, m := range []string{newMarker(kind, "value"), "[REDACTED:" + kind + ":hmac=0a1b2c3d]", "[REDACTED:" + kind + "]"} {
			in := []string{"tool", "--password", m, "password=" + m, "API_TOKEN=" + m}
			if out := classify.RedactArgs(in); strings.Join(out, " ") != strings.Join(in, " ") {
				t.Errorf("classify redacts the %s marker again:\n in %q\nout %q", kind, in, out)
			}
		}
	}
}
