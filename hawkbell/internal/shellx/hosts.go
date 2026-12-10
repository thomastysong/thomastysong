package shellx

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
)

// urlSchemes are the schemes extracted from arbitrary text. The list is
// closed so that "foo://" noise in arguments does not become a URL.
var urlSchemes = []string{
	"https://", "http://", "ftp://", "ftps://", "sftp://", "scp://", "ssh://", "git://",
	"ws://", "wss://", "smtp://", "smtps://", "tftp://", "ldap://", "ldaps://", "smb://",
	"s3://", "gs://", "rsync://", "telnet://", "gopher://", "dict://", "file://",
	"git+https://", "git+ssh://", "git+http://",
}

// findURLs returns every URL in s. It is a hand scanner rather than a regex
// because it runs on every argument of every command.
func findURLs(s string) []string {
	if !strings.Contains(s, "://") {
		return nil
	}
	var out []string
	for i := 0; i < len(s); {
		j := strings.Index(s[i:], "://")
		if j < 0 {
			break
		}
		j += i
		// Walk back over the scheme.
		st := j
		for st > 0 && (isAlnum(s[st-1]) || s[st-1] == '+' || s[st-1] == '-' || s[st-1] == '.') {
			st--
		}
		scheme := strings.ToLower(s[st : j+3])
		known := false
		for _, k := range urlSchemes {
			if strings.HasSuffix(scheme, k) {
				st = j + 3 - len(k)
				known = true
				break
			}
		}
		end := j + 3
		for end < len(s) && !urlStop(s[end]) && !(s[end] == ',' && schemeAt(s[end+1:])) {
			end++
		}
		if known && end > j+3 {
			u := strings.TrimRight(s[st:end], ".,;:!?)]}'\"")
			out = append(out, u)
			if len(out) >= 32 {
				break
			}
		}
		i = end
		if i <= j {
			i = j + 3
		}
	}
	return out
}

// schemeAt reports whether s starts with a scheme findURLs extracts: a
// comma before one separates two URLs (GOPROXY=https://a,https://b).
func schemeAt(s string) bool {
	for _, k := range urlSchemes {
		if len(s) >= len(k) && strings.EqualFold(s[:len(k)], k) {
			return true
		}
	}
	return false
}

func urlStop(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '"', '\'', '<', '>', '`', '|', '\\', '^', '{', '}', '(', ')', ';':
		return true
	}
	return c < 0x20 || c == 0x7f
}

// maxHostPort is the longest host[:port] an authority can hold: a 255-byte
// name (or a bracketed IPv6 literal of that size) and ":65535".
const maxHostPort = 255 + len("[]") + len(":65535")

// maxURLFact bounds one entry of Facts.URLs.
const maxURLFact = 2048

// urlHost extracts the host of a URL or scheme-less host/path reference:
// userinfo stripped, port removed, lower-case, IPv6 brackets removed.
//
// It returns "" when what follows the last '@' is longer than any
// host[:port]. That is a credential whose '@' was lost (the lexers cap one
// word at maxWord) or padding: reading a host out of it would report the
// user name ("deploy" in "https://deploy:<token>...") as the destination.
func urlHost(raw string) string {
	s := raw
	if i := strings.Index(s, "://"); i >= 0 {
		if strings.EqualFold(s[:i], "file") {
			return ""
		}
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > maxHostPort {
		return ""
	}
	return cleanHost(s)
}

func cleanHost(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			return strings.ToLower(s[1:i])
		}
		return ""
	}
	// A single colon is host:port; more than one is a bare IPv6 address.
	if strings.Count(s, ":") == 1 {
		s = s[:strings.IndexByte(s, ':')]
	}
	s = strings.ToLower(strings.TrimRight(s, "."))
	if !validHost(s) {
		return ""
	}
	return s
}

// validHost accepts DNS names, IP literals and unresolved "$VAR" hosts. It
// rejects flags, paths and anything with characters a host cannot contain.
func validHost(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '-' || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAlnum(c) || c == '.' || c == '-' || c == '_' || c == ':' || c == '$' || c == '%' {
			continue
		}
		return false
	}
	return true
}

// userinfoKind is the marker kind package classify gives credentials in a
// URL's userinfo (classify.KindBasicAuthURL). shellx does not import
// classify; TestUserinfoMarkerMatchesClassify keeps the two in step.
const userinfoKind = "basic_auth_url"

// redactUserinfo replaces URL credentials with a redaction marker. Facts may
// be quoted in detection evidence, and "https://user:token@host" is the most
// common way a secret ends up inside an otherwise harmless fact.
//
// The marker is classify's, byte for byte: "[REDACTED:basic_auth_url:<fp>]"
// with fp the first 8 hex digits of an UNKEYED SHA-256 of the userinfo. That
// fingerprint is an offline guessing oracle for a short password, so it must
// not leave the endpoint as written; using classify's exact shape is what
// makes package privacy rewrite it on the way out (keyed with the tenant
// key, or removed when there is none), exactly as it does for classify's
// own markers. Any other shape would pass through privacy untouched.
//
// An authority whose host[:port] part is longer than any host can be is
// replaced whole: it is a credential whose '@' was lost before this point
// (a word over maxWord) or padding, and nothing in it is a usable host.
func redactUserinfo(u string) string {
	i := strings.Index(u, "://")
	if i < 0 {
		return u
	}
	rest := u[i+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	auth := rest[:end]
	at := strings.LastIndexByte(auth, '@')
	if len(auth)-(at+1) > maxHostPort {
		return u[:i+3] + userinfoMarker(auth) + rest[end:]
	}
	if at <= 0 {
		return u
	}
	info := auth[:at]
	// "git@" and other bare user names carry no secret.
	if !strings.Contains(info, ":") && len(info) < 20 {
		return u
	}
	return u[:i+3] + userinfoMarker(info) + rest[at:]
}

func userinfoMarker(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "[REDACTED:" + userinfoKind + ":" + hex.EncodeToString(sum[:4]) + "]"
}

// url records a URL and its host.
//
// Both are read from the whole URL, and only the stored fact is clipped.
// Clipping first cut the '@' off a userinfo longer than the clip (Azure AD
// and JWT access tokens run 1.5 to 2.5 KB): the credential was stored in
// clear, the user name was reported as the host, and padding the userinfo
// was enough to hide the real destination from every host rule.
func (a *analyzer) url(u string) {
	u = strings.TrimSpace(u)
	if u == "" {
		return
	}
	a.host(urlHost(u))
	addUniq(&a.f.URLs, clipFact(redactUserinfo(u), maxURLFact))
}

// clipFact cuts s to at most n bytes on a rune boundary, and never inside
// a "[REDACTED:...]" marker: a marker cut before its ']' keeps all or part
// of its unkeyed fingerprint in a shape package privacy does not rewrite.
func clipFact(s string, n int) string {
	if len(s) <= n {
		return s
	}
	c := clip(s, n)
	// A marker holds no '[', so a cut inside one leaves its '[' last.
	if k := strings.LastIndexByte(c, '['); k >= 0 && strings.HasPrefix(s[k:], "[REDACTED:") && !strings.Contains(c[k:], "]") {
		c = c[:k]
	}
	return c
}

func (a *analyzer) host(h string) {
	h = cleanHost(h)
	if h == "" {
		return
	}
	addUniq(&a.f.Hosts, h)
}

// scanURLs records every URL found in free text (arguments, inline code).
func (a *analyzer) scanURLs(s string) {
	for _, u := range findURLs(s) {
		a.url(u)
	}
}

// devTCPHost recognises bash's /dev/tcp/host/port and /dev/udp/host/port.
func devTCPHost(p string) (string, bool) {
	var rest string
	switch {
	case strings.HasPrefix(p, "/dev/tcp/"):
		rest = p[len("/dev/tcp/"):]
	case strings.HasPrefix(p, "/dev/udp/"):
		rest = p[len("/dev/udp/"):]
	default:
		return "", false
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return rest, rest != ""
}

// isLoopback reports a host that is this machine without asking DNS:
// localhost and the names under .localhost (RFC 6761), the loopback and
// unspecified literals, Docker's name for the host, and an IPv4 address
// written from "127." (127.0.0.1, 127.1.2.3, 127.1). A DNS name that only
// starts with "127." (127.0.0.1.nip.io, 127.exfil.example.net) is answered
// by whoever runs its zone and can point anywhere, so it is not one.
func isLoopback(h string) bool {
	switch h {
	case "localhost", "::1", "0.0.0.0", "ip6-localhost", "host.docker.internal":
		return true
	}
	if strings.HasSuffix(h, ".localhost") {
		return true
	}
	if !strings.HasPrefix(h, "127.") {
		return false
	}
	v, ok := inetAton(h)
	return ok && v>>24 == 127
}

// mayBeThisHost reports whether a host an ssh client is given may be this
// machine: a loopback name, a localhost alias of /etc/hosts, or an address
// that getaddrinfo reads as 127/8, 0.0.0.0, ::1 or :: in any spelling it
// accepts ("0", "2130706433", "0x7f000001", "0177.0.0.1", "0x7f.1",
// "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1"). It is wider than isLoopback on
// purpose: it decides that a key lands in this machine's authorized_keys,
// where a wrong yes only raises the class. isLoopback, which exempts
// traffic from the exfiltration rules, stays literal.
func mayBeThisHost(h string) bool {
	if isLoopback(h) {
		return true
	}
	switch h {
	case "localhost.localdomain", "localhost4", "localhost6", "localhost4.localdomain4",
		"localhost6.localdomain6", "ip6-loopback":
		return true
	}
	if strings.Contains(h, ":") {
		ip, err := netip.ParseAddr(h)
		if err != nil {
			return false
		}
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	if v, ok := inetAton(h); ok {
		return v>>24 == 127 || v == 0
	}
	return false
}

// inetAton parses an IPv4 address as glibc's inet_aton does: one to four
// parts separated by dots, each decimal, octal (a leading 0) or hex (a
// leading 0x), the last part filling the bytes that remain.
func inetAton(s string) (uint32, bool) {
	if s == "" || len(s) > 64 {
		return 0, false
	}
	var parts [4]uint64
	n := 0
	for {
		if n == len(parts) || s == "" || s[0] < '0' || s[0] > '9' {
			return 0, false
		}
		base := uint64(10)
		if s[0] == '0' {
			base, s = 8, s[1:]
			if s != "" && (s[0] == 'x' || s[0] == 'X') {
				base, s = 16, s[1:]
			}
		}
		var v uint64
		for s != "" && s[0] != '.' {
			d := hexVal(s[0])
			if d >= base {
				return 0, false
			}
			if v = v*base + d; v > 0xffffffff {
				return 0, false
			}
			s = s[1:]
		}
		parts[n] = v
		n++
		if s == "" {
			break
		}
		s = s[1:] // the dot
	}
	var out uint64
	for i := 0; i < n-1; i++ {
		if parts[i] > 0xff {
			return 0, false
		}
		out |= parts[i] << (24 - 8*uint(i))
	}
	if parts[n-1] > 0xffffffff>>(8*uint(n-1)) {
		return 0, false
	}
	return uint32(out | parts[n-1]), true
}

// allLoopback reports whether every destination is the local machine. Posting
// a file to a dev server on localhost is routine and is not exfiltration.
func allLoopback(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if !isLoopback(h) {
			return false
		}
	}
	return true
}

func hostIn(h string, list []string) bool {
	for _, d := range list {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// Paste and one-shot file drop services (threats.md EXFIL_HOSTS plus the
// usual suspects). A data-carrying request to one of them is paste_post.
var pasteHosts = []string{
	"pastebin.com", "paste.ee", "hastebin.com", "dpaste.com", "dpaste.org", "ix.io", "0x0.st",
	"transfer.sh", "termbin.com", "sprunge.us", "paste.rs", "file.io", "rentry.co", "bashupload.com",
	"temp.sh", "catbox.moe", "tmpfiles.org", "clbin.com", "privatebin.net", "paste.debian.net",
	"paste.ubuntu.com", "ghostbin.com", "controlc.com", "pastes.io", "oshi.at", "uguu.se", "p.ip.fi",
	"paste.c-net.org", "gofile.io", "anonfiles.com",
}

// Request-capture services: any request to them leaks whatever is in it.
var sinkHosts = []string{
	"webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "pipedream.com",
	"interact.sh", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
	"oastify.com", "burpcollaborator.net", "requestcatcher.com", "beeceptor.com", "hookbin.com",
	"webhook.cool", "smee.io", "canarytokens.com", "ngrok.io", "ngrok-free.app", "ngrok.app",
	"trycloudflare.com", "dnslog.cn", "ceye.io",
}

// Chat and automation webhooks: a sink only when the request carries data.
var chatHookHosts = []string{
	"hooks.slack.com", "discord.com", "discordapp.com", "api.telegram.org", "webhook.office.com",
	"hooks.zapier.com", "maker.ifttt.com", "hook.integromat.com", "ntfy.sh", "api.pushover.net",
}

var metadataHosts = []string{
	"169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google.internal",
	"metadata.goog", "fd00:ec2::254", "metadata.azure.internal",
}

func isPasteHost(h string) bool { return hostIn(h, pasteHosts) }
func isSinkHost(h string) bool  { return hostIn(h, sinkHosts) }
func isChatHook(h string) bool  { return hostIn(h, chatHookHosts) }

func isMetadataHost(h string) bool {
	for _, m := range metadataHosts {
		if h == m {
			return true
		}
	}
	return false
}

// netSend classifies a data-carrying request to the given destinations.
// fileUpload distinguishes "a file leaves" from "inline data leaves".
func (a *analyzer) netSend(hosts []string, urls []string, fileUpload, hasData bool) {
	if allLoopback(hosts) {
		return
	}
	if fileUpload {
		a.exfil("http_upload_file")
	} else if hasData {
		a.exfil("http_post_data")
	}
	for _, h := range hosts {
		if isPasteHost(h) && (fileUpload || hasData) {
			a.exfil("paste_post")
		}
		if isSinkHost(h) {
			a.exfil("webhook_post")
		}
		if isChatHook(h) && (fileUpload || hasData || chatSendURL(urls)) {
			a.exfil("webhook_post")
		}
	}
}

// chatSendURL spots bot API calls that send a message with data in the URL
// itself (Telegram sendMessage?text=...).
func chatSendURL(urls []string) bool {
	for _, u := range urls {
		l := strings.ToLower(u)
		if strings.Contains(l, "/sendmessage") || strings.Contains(l, "/senddocument") || strings.Contains(l, "/api/webhooks/") {
			return true
		}
	}
	return false
}

// remoteSpec parses scp/rsync style "[user@]host:path". Windows drive letters
// and URLs are not remote specs.
func remoteSpec(s string) (host string, ok bool) {
	if strings.Contains(s, "://") {
		switch {
		case hasPrefixFold(s, "scp://"), hasPrefixFold(s, "sftp://"), hasPrefixFold(s, "rsync://"), hasPrefixFold(s, "ssh://"):
			h := urlHost(s)
			return h, h != ""
		}
		return "", false
	}
	i := strings.IndexByte(s, ':')
	if i <= 1 {
		// "C:\x" or ":path".
		return "", false
	}
	if strings.ContainsAny(s[:i], "/\\") {
		return "", false
	}
	h := s[:i]
	if at := strings.LastIndexByte(h, '@'); at >= 0 {
		h = h[at+1:]
	}
	h = cleanHost(h)
	return h, h != ""
}

// sshTarget parses "[user@]host" or "ssh://[user@]host[:port]".
func sshTarget(s string) string {
	if strings.Contains(s, "://") {
		return urlHost(s)
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	return cleanHost(s)
}
