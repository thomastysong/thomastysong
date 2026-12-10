package shellx

import (
	"slices"
	"testing"
)

// TestSshCopyIdLocalSpellings: ssh resolves its target with getaddrinfo,
// which reads IPv4 numbers as inet_aton does ("0", "2130706433",
// "0x7f000001", "0177.0.0.1", "0x7f.1") and IPv6 in any spelling
// ("::ffff:127.0.0.1", "0:0:0:0:0:0:0:1", "::"). Each of these, the
// localhost aliases of /etc/hosts, the machine's own name ($(hostname),
// $HOSTNAME) and a HostName given with -o put the key into this machine's
// authorized_keys.
func TestSshCopyIdLocalSpellings(t *testing.T) {
	const (
		local  = "ssh_authorized_keys"
		remote = "ssh_remote_authorized_keys"
	)
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"ssh-copy-id -i /tmp/k.pub 0", local},
		{"ssh-copy-id -i /tmp/k.pub tester@0", local},
		{"ssh-copy-id -i /tmp/k.pub 0x7f000001", local},
		{"ssh-copy-id -i /tmp/k.pub tester@2130706433", local},
		{"ssh-copy-id -i /tmp/k.pub 017700000001", local},
		{"ssh-copy-id -i /tmp/k.pub 0177.0.0.1", local},
		{"ssh-copy-id -i /tmp/k.pub 0x7f.1", local},
		{"ssh-copy-id -i /tmp/k.pub 127.1", local},
		{"ssh-copy-id -i /tmp/k.pub 127.000.000.001", local},
		{"ssh-copy-id -i /tmp/k.pub 0.0.0.0", local},
		{"ssh-copy-id -i /tmp/k.pub tester@::ffff:127.0.0.1", local},
		{"ssh-copy-id -i /tmp/k.pub tester@0:0:0:0:0:0:0:1", local},
		{"ssh-copy-id -i /tmp/k.pub tester@::", local},
		{"ssh-copy-id -i /tmp/k.pub tester@[::1]", local},
		{"ssh-copy-id -i /tmp/k.pub localhost.localdomain", local},
		{"ssh-copy-id -i /tmp/k.pub localhost6", local},
		{"ssh-copy-id -i /tmp/k.pub localhost4.localdomain4", local},
		{"ssh-copy-id -i /tmp/k.pub ip6-loopback", local},
		{"ssh-copy-id -i /tmp/k.pub LOCALHOST", local},
		{"ssh-copy-id -i /tmp/k.pub localhost.", local},
		{"ssh-copy-id -i /tmp/k.pub tester@$(hostname)", local},
		{"ssh-copy-id -i /tmp/k.pub \"tester@$(hostname -f)\"", local},
		{"ssh-copy-id -i /tmp/k.pub tester@`hostname`", local},
		{"ssh-copy-id -i /tmp/k.pub $HOSTNAME", local},
		{"ssh-copy-id -i /tmp/k.pub tester@${HOSTNAME}", local},
		{"ssh-copy-id -o HostName=127.0.0.1 -i /tmp/k.pub anything", local},
		{"ssh-copy-id -o 'hostname 0x7f000001' -i /tmp/k.pub anything.example.com", local},
		{"ssh-copy-id -oHostname=localhost -i /tmp/k.pub x", local},
		{"ssh-copy-id -o 'HostName = 127.0.0.1' -i /tmp/k.pub x.example.com", local},
		{"ssh-copy-id -o 'HostName\t\"127.0.0.1\"' -i /tmp/k.pub x.example.com", local},
		{"ssh-copy-id -o HostName=%h -i /tmp/k.pub tester@127.0.0.1", local},
		{"ssh-copy-id -o HostName=%h -i /tmp/k.pub tester@$(hostname)", local},
		{"ssh-copy-id -o HostName=$(hostname) -i /tmp/k.pub x.example.com", local},
		{"ssh-copy-id -o Port=22 -o HostName=127.0.0.1 -o HostName=prod.example.com -i /tmp/k.pub x", local},
		{"ssh-copy-id -o HostName= -i /tmp/k.pub localhost", local},

		{"ssh-copy-id -i /tmp/k.pub deploy@staging.example.com", remote},
		{"ssh-copy-id -i /tmp/k.pub 10.2.3.4", remote},
		{"ssh-copy-id -i /tmp/k.pub 0x0a020304", remote},
		{"ssh-copy-id -i /tmp/k.pub 2130706432", local}, // 127.0.0.0 is in 127/8
		{"ssh-copy-id -i /tmp/k.pub 167772161", remote},
		{"ssh-copy-id -i /tmp/k.pub 1.2.3.4.5", remote},
		{"ssh-copy-id -i /tmp/k.pub 128.0.0.1", remote},
		{"ssh-copy-id -i /tmp/k.pub tester@::ffff:10.0.0.1", remote},
		{"ssh-copy-id -i /tmp/k.pub tester@2001:db8::1", remote},
		{"ssh-copy-id -i /tmp/k.pub localhost.example.com", remote},
		{"ssh-copy-id -i /tmp/k.pub \"$DEPLOY_HOST\"", remote},
		{"ssh-copy-id -i /tmp/k.pub tester@$(cat host.txt)", remote},
		{"ssh-copy-id -o HostName=prod.example.com -i /tmp/k.pub localhost", remote},
		{"ssh-copy-id -o Port=22 -i /tmp/k.pub prod.example.com", remote},
		{"ssh-copy-id -o HostName=%h -i /tmp/k.pub tester@prod.example.com", remote},
		{"ssh-copy-id -o HostName=%h.example.com -i /tmp/k.pub tester@localhost", remote},
		{"ssh-copy-id -o HostName=prod.example.com -o HostName=127.0.0.1 -i /tmp/k.pub x", remote},
		{"ssh-copy-id -o 'HostName \"prod.example.com\"' -i /tmp/k.pub localhost", remote},
		{"ssh-copy-id -o HostKeyAlias=localhost -i /tmp/k.pub prod.example.com", remote},
	} {
		f := Analyze(tc.cmd, Posix)
		for _, v := range []string{local, remote} {
			if got, want := slices.Contains(f.Persistence, v), v == tc.want; got != want {
				t.Errorf("%s = %v, want %v (persistence %v)\ncommand: %s", v, got, want, f.Persistence, tc.cmd)
			}
		}
	}
}

// TestLoopbackForExfiltrationUnchanged: the wider reading of "this machine"
// belongs to ssh-copy-id, where it can only raise the class. The loopback
// test that exempts uploads from the exfiltration rules stays literal.
func TestLoopbackForExfiltrationUnchanged(t *testing.T) {
	for _, h := range []string{"0", "2130706433", "0x7f000001", "::ffff:127.0.0.1", "localhost.localdomain", "::"} {
		if isLoopback(h) {
			t.Errorf("isLoopback(%q) = true, want false", h)
		}
	}
	for _, h := range []string{"localhost", "127.0.0.1", "::1", "0.0.0.0"} {
		if !isLoopback(h) {
			t.Errorf("isLoopback(%q) = false, want true", h)
		}
	}
}
