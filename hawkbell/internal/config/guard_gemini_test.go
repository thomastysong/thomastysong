package config

import "testing"

// guard.gemini_confirm turns a rule's "ask" into Gemini CLI's own
// confirmation dialog. It is off unless the file says otherwise, because a
// non-interactive Gemini session waits on that dialog for ever.
func TestGuardGeminiConfirm(t *testing.T) {
	c, err := Load("", "/d")
	if err != nil {
		t.Fatal(err)
	}
	if c.Guard.GeminiConfirm {
		t.Fatal("guard.gemini_confirm must default to off")
	}
	for _, tc := range []struct {
		name, body string
		want       bool
		bad        bool
	}{
		{"on", "guard:\n  mode: advisory\n  gemini_confirm: true\n", true, false},
		{"off", "guard:\n  mode: advisory\n  gemini_confirm: false\n", false, false},
		{"guard section without the key", "guard:\n  mode: advisory\n", false, false},
		// The key is accepted with the guard off: it then has no effect,
		// and a fleet may write one file for hosts with and without guard.
		{"on with guard off", "guard:\n  gemini_confirm: true\n", true, false},
		{"not a boolean", "guard:\n  gemini_confirm: always\n", false, true},
		{"a list", "guard:\n  gemini_confirm: [true]\n", false, true},
		{"misspelt", "guard:\n  gemini_confirmation: true\n", false, true},
		{"in the wrong section", "sources:\n  hooks:\n    gemini_confirm: true\n", false, true},
	} {
		c, err := Load(write(t, tc.body), "/d")
		if tc.bad {
			if err == nil {
				t.Errorf("%s: accepted", tc.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if c.Guard.GeminiConfirm != tc.want {
			t.Errorf("%s: gemini_confirm = %v, want %v", tc.name, c.Guard.GeminiConfirm, tc.want)
		}
		if c.Guard.MaxResponse != "ask" || c.Guard.Deadline.D() <= 0 {
			t.Errorf("%s: the other guard defaults were lost: %+v", tc.name, c.Guard)
		}
	}
}
