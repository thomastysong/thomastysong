package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// programArgCase is one command whose credential stands as a plain
// argument. The value is 16 bytes and does not look generated, so only
// the program's rule can find it, not the unlabelled-token pass.
type programArgCase struct {
	name  string
	argv  []string
	value string   // must not ship
	keep  []string // must ship
}

func programArgCases() []programArgCase {
	pw := "CanaryPw16-a!xyz"
	return []programArgCase{
		{"htpasswd -b", []string{"htpasswd", "-b", "-c", "/etc/nginx/.htpasswd", "admin", pw}, pw, []string{"/etc/nginx/.htpasswd", "admin"}},
		{"htpasswd -bc", []string{"htpasswd", "-bc", "/etc/nginx/.htpasswd", "admin", pw}, pw, []string{"/etc/nginx/.htpasswd", "admin"}},
		{"htpasswd -B -b", []string{"htpasswd", "-B", "-b", "/etc/nginx/.htpasswd", "admin", pw}, pw, []string{"admin"}},
		{"htpasswd -bB -C cost", []string{"htpasswd", "-bB", "-C", "12", "/etc/nginx/.htpasswd", "admin", pw}, pw, []string{"admin"}},
		{"htpasswd -nb", []string{"htpasswd", "-nb", "admin", pw}, pw, []string{"admin"}},
		{"htpasswd -nbB", []string{"htpasswd", "-nbB", "admin", pw}, pw, []string{"admin"}},
		{"sudo htpasswd -b", []string{"sudo", "htpasswd", "-b", "/etc/nginx/.htpasswd", "admin", pw}, pw, []string{"admin"}},
		{"setx NAME VALUE", []string{"setx", "DB_PASSWORD", pw}, pw, []string{"DB_PASSWORD"}},
		{"setx /m NAME VALUE", []string{"setx.exe", "/m", "API_TOKEN", pw}, pw, []string{"API_TOKEN"}},
		{"setx /p", []string{"setx", "/s", "srv01", "/u", "ops", "/p", pw, "PATHX", "C:/tools"}, pw, []string{"srv01", "PATHX", "C:/tools"}},
		{"setx /p, secret name", []string{"setx", "/s", "srv01", "/u", "ops", "/p", pw, "DB_PASSWORD", "x" + pw}, "x" + pw, []string{"srv01", "DB_PASSWORD"}},
		{"gh secret set --body", []string{"gh", "secret", "set", "DEPLOY", "--body", pw}, pw, []string{"DEPLOY"}},
		{"gh secret set -b", []string{"gh", "secret", "set", "DEPLOY", "-b", pw, "--repo", "acme/app"}, pw, []string{"DEPLOY", "acme/app"}},
		{"gh secret set --body=", []string{"gh", "secret", "set", "PROD_DB_URL", "--body=" + pw}, pw, []string{"PROD_DB_URL"}},
		{"gh secret set -b attached", []string{"gh", "secret", "set", "DOCKERHUB_USER", "--org", "acme", "-b" + pw}, pw, []string{"DOCKERHUB_USER", "acme"}},
	}
}

// Each form ships no value, as an argument vector (what the process
// monitor records) and as a command line, in every profile.
func TestProgramPlainArgumentCredentials(t *testing.T) {
	for _, c := range programArgCases() {
		cmd := strings.Join(c.argv, " ")
		for _, prof := range Profiles {
			p := &Policy{Profile: prof, Key: testKey}
			resetCommandMemo()
			out, _, _ := p.Emit(shellEvent(cmd))
			pe := activity(event.TypeProcessExec)
			pe.Source = event.SourceProcess
			pe.Process = &event.Process{PID: 7, Name: progName(c.argv[0]), Args: c.argv}
			po, _, _ := p.Emit(pe)
			for form, l := range map[string]string{"command": line(t, out), "argv": line(t, po)} {
				if strings.Contains(l, c.value) {
					t.Errorf("%s/%s/%s: the credential shipped:\n%s", c.name, prof, form, l)
				}
				for _, k := range c.keep {
					if !strings.Contains(l, jsonEsc(k)) {
						t.Errorf("%s/%s/%s: %q was redacted too:\n%s", c.name, prof, form, k, l)
					}
				}
			}
		}
	}
}

// Neighbours that carry no credential keep their arguments.
func TestProgramPlainArgumentNeighbours(t *testing.T) {
	for _, argv := range [][]string{
		{"htpasswd", "-D", "/etc/nginx/.htpasswd", "admin"},
		{"htpasswd", "-c", "/etc/nginx/.htpasswd", "admin"},
		{"htpasswd", "-n", "admin"},
		{"setx", "PATHX", `C:\tools`},
		{"setx", "/m", "JAVA_HOME", `C:\jdk`},
		{"gh", "variable", "set", "DEPLOY", "--body", "production-east"},
		{"gh", "secret", "list", "--repo", "acme/app"},
		{"gh", "secret", "delete", "DEPLOY"},
		{"gh", "pr", "create", "-b", "fixes the login page"},
	} {
		red := redactArgv(argv)
		if strings.Join(red, "\x00") != strings.Join(argv, "\x00") {
			t.Errorf("over-redacted %q -> %q", argv, red)
		}
	}
}

// A value piped into "gh secret set" is the secret it stores.
func TestGhSecretSetFromStdin(t *testing.T) {
	pw := "CanaryPw16-b!xyz"
	resetCommandMemo()
	out, _ := redactCommand("printf %s "+pw+" | gh secret set DEPLOY --repo acme/app", "")
	if strings.Contains(out, pw) {
		t.Errorf("the piped value shipped: %q", out)
	}
}

// programArgCanaries put the plain-argument forms into the canary corpus,
// as command lines and as process argument vectors. Their values do not
// look generated, so the corpus measures the program rules and not the
// unlabelled-token pass.
func programArgCanaries() []canary {
	var cs []canary
	for _, c := range programArgCases() {
		c := c
		cs = append(cs,
			canary{name: "plainarg/command/" + c.name, build: func() *event.Event { return shellEvent(strings.Join(c.argv, " ")) }},
			canary{name: "plainarg/process/" + c.name, build: func() *event.Event {
				e := activity(event.TypeProcessExec)
				e.Source = event.SourceProcess
				e.Process = &event.Process{PID: 4242, PPID: 1, Name: progName(c.argv[0]), Exe: "/usr/bin/" + c.argv[0], Args: c.argv, User: "bob"}
				return e
			}})
	}
	return cs
}
