package main

import (
	"strings"
	"testing"
)

// commentOf returns the comment lines directly above key in the written
// configuration, joined into one line.
func commentOf(t *testing.T, yamlText, key string) string {
	t.Helper()
	lines := strings.Split(yamlText, "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), key+":") {
			var c []string
			for j := i - 1; j >= 0 && strings.HasPrefix(strings.TrimSpace(lines[j]), "#"); j-- {
				c = append([]string{strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[j]), "#"))}, c...)
			}
			return strings.Join(c, " ")
		}
	}
	t.Fatalf("key %q is not in the written configuration", key)
	return ""
}

// What `hawkbell export config` says about two keys an operator can
// easily misread.
func TestConfigWording(t *testing.T) {
	b, err := defaultConfigYAML("/var/lib/hawkbell")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)

	// privacy.exclude.repos matches what is written in the repository's
	// own git config, not what `git remote -v` would print.
	repos := commentOf(t, text, "repos")
	for _, want := range []string{".git/config", "origin", "insteadOf"} {
		if !strings.Contains(repos, want) {
			t.Errorf("privacy.exclude.repos comment does not mention %q: %q", want, repos)
		}
	}
	if repos == "Repository remotes." {
		t.Errorf("privacy.exclude.repos comment does not say where the remote is read from")
	}

	// guard.gemini_confirm is written with its default (off) and says
	// plainly what it costs a session nobody is watching.
	if !strings.Contains(text, "\n  gemini_confirm: false\n") {
		t.Errorf("guard.gemini_confirm is not written as false:\n%s", text)
	}
	confirm := commentOf(t, text, "gemini_confirm")
	for _, want := range []string{"Gemini CLI", "confirmation dialog", "gemini -p", "waits", "for ever"} {
		if !strings.Contains(confirm, want) {
			t.Errorf("guard.gemini_confirm comment does not mention %q: %q", want, confirm)
		}
	}
}
