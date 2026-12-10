package privacy

import "strings"

// Account names in the text of a posture check. The sensor writes that
// text, sometimes from the record's own identity fields, so with
// pseudonyms on the name would ship next to its pseudonym in check.owner.
// It is replaced where the text uses it as an account, and nowhere else:
// accounts are often named like programs, catalog ids, images and
// directories ("node" in the official Node images, "claude" in agent
// devcontainers, "ubuntu" in cloud images, "app" in many containers), and
// "asset.mcp.command=node" or "/srv/app/server.js" is evidence, not an
// identity.
//
// An occurrence (a whole word, outside redaction markers) is an identity
// when it is
//   - the whole field;
//   - the value of an identity key: owner=, user=, uid=, account=,
//     group=, proc=, login= and dotted forms (asset.owner=, user.name=,
//     process.user=), also with ":" and quotes ("owner": "x");
//   - a home directory: /home/<n>, /Users/<n>, X:\Users\<n> (either
//     separator, any parent such as /var/home), or ~<n>, when the name
//     is not followed by ".", "-", "+" or "@" (/home/node.bak is another
//     directory);
//   - the word after "user", "account", "owner", "group", "username" or
//     "login", after "owned by", "written by", "created by" or
//     "modified by", or after "not" in a clause that says "owned by" or
//     "owner" ("owned by root, not <n>").

// identityKeyLast are the last components of a key whose value is an
// account; identityKeyNamed are those whose "name" or "id" is one.
var (
	identityKeyLast = map[string]bool{
		"owner": true, "user": true, "username": true, "uid": true, "account": true,
		"group": true, "proc": true, "login": true, "uname": true,
	}
	identityKeyNamed = map[string]bool{"user": true, "owner": true, "account": true, "group": true}
	identityWord     = map[string]bool{
		"user": true, "account": true, "owner": true, "group": true, "username": true, "login": true,
	}
	identityByWord = map[string]bool{"owned": true, "written": true, "created": true, "modified": true}
)

const (
	maxIdentityKey = 64 // bytes of a key read back from "="
	maxClauseBack  = 96 // bytes searched back for "owned by" before "not"
)

// replaceIdentity replaces name in s where it stands as an account (see
// above), folding ASCII case when fold is set. It returns the result and
// the number of replacements. The work is linear in len(s): each
// occurrence looks back a bounded number of bytes.
func replaceIdentity(s, name, repl string, fold bool) (string, int) {
	if name == "" || len(name) > len(s) {
		return s, 0
	}
	hay, needle := s, name
	if fold {
		hay, needle = asciiLowerStr(s), asciiLowerStr(name)
	}
	if !strings.Contains(hay, needle) {
		return s, 0
	}
	spans := protectedSpans(s)
	lo, hi := trimSpaceBounds(hay)
	var b strings.Builder
	n, last := 0, 0
	for off := 0; off+len(needle) <= len(hay); {
		i := strings.Index(hay[off:], needle)
		if i < 0 {
			break
		}
		i += off
		end := i + len(needle)
		if (i > 0 && nameWordByte(hay[i-1])) || (end < len(hay) && nameWordByte(hay[end])) || inSpans(spans, i, end) ||
			!(i == lo && end == hi || identityAt(hay, i, end)) {
			off = i + 1
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString(repl)
		last, off = end, end
		n++
	}
	if n == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), n
}

func nameWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c >= 0x80
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func trimSpaceBounds(s string) (int, int) {
	lo, hi := 0, len(s)
	for lo < hi && (s[lo] == ' ' || s[lo] == '\t') {
		lo++
	}
	for hi > lo && (s[hi-1] == ' ' || s[hi-1] == '\t') {
		hi--
	}
	return lo, hi
}

// identityAt reports whether the occurrence s[i:end] stands as an account.
func identityAt(s string, i, end int) bool {
	return identityValue(s, i) || homeSegment(s, i, end) || identitySentence(s, i)
}

// identityValue: the value of an identity key ("owner=n", "asset.owner=n",
// "user.name=n", `"owner": "n"`).
func identityValue(s string, i int) bool {
	j := i
	if j > 0 && (s[j-1] == '"' || s[j-1] == '\'') {
		j--
	}
	for k := 0; k < 2 && j > 0 && s[j-1] == ' '; k++ {
		j--
	}
	if j == 0 || (s[j-1] != '=' && s[j-1] != ':') {
		return false
	}
	j--
	for k := 0; k < 2 && j > 0 && s[j-1] == ' '; k++ {
		j--
	}
	if j > 0 && (s[j-1] == '"' || s[j-1] == '\'') {
		j--
	}
	start := j
	for start > 0 && j-start < maxIdentityKey {
		c := s[start-1]
		if !(nameWordByte(c) && c < 0x80 || c == '.' || c == '-') {
			break
		}
		start--
	}
	if start == j {
		return false
	}
	key := asciiLowerStr(s[start:j])
	parts := strings.FieldsFunc(key, func(r rune) bool { return r == '.' || r == '_' || r == '-' })
	if len(parts) == 0 {
		return false
	}
	lastPart := parts[len(parts)-1]
	if identityKeyLast[lastPart] {
		return true
	}
	return (lastPart == "name" || lastPart == "id") && len(parts) > 1 && identityKeyNamed[parts[len(parts)-2]]
}

// homeSegment: /home/<n>, /Users/<n>, X:\Users\<n> (any parent, either
// separator, doubled backslashes), or ~<n>; the name must end the
// component (/home/node.bak is another directory).
func homeSegment(s string, i, end int) bool {
	if end < len(s) && strings.IndexByte(".-+@~$%", s[end]) >= 0 {
		return false
	}
	if i > 0 && s[i-1] == '~' {
		return i == 1 || !nameWordByte(s[i-2]) && !isSep(s[i-2])
	}
	j := i
	for k := 0; k < 2 && j > 0 && isSep(s[j-1]); k++ {
		j--
	}
	if j == i {
		return false
	}
	for _, dir := range []string{"home", "users"} {
		if j < len(dir)+1 {
			continue
		}
		if strings.EqualFold(s[j-len(dir):j], dir) && isSep(s[j-len(dir)-1]) {
			return true
		}
	}
	return false
}

// identitySentence: the word after "user", "owner", "account", "group",
// "owned by" and their kin, or after "not" in a clause about ownership.
func identitySentence(s string, i int) bool {
	j := i
	for k := 0; k < 2 && j > 0 && s[j-1] == ' '; k++ {
		j--
	}
	if j == i {
		return false
	}
	w, ws := prevWord(s, j)
	switch {
	case identityWord[w]:
		return true
	case w == "by":
		k := ws
		for n := 0; n < 2 && k > 0 && s[k-1] == ' '; n++ {
			k--
		}
		w2, _ := prevWord(s, k)
		return identityByWord[w2]
	case w == "not":
		from := ws - maxClauseBack
		if from < 0 {
			from = 0
		}
		clause := asciiLowerStr(s[from:ws])
		if k := strings.LastIndexAny(clause, ";\n"); k >= 0 {
			clause = clause[k+1:]
		}
		return strings.Contains(clause, "owned by") || strings.Contains(clause, "owner")
	}
	return false
}

// prevWord returns the run of ASCII letters (at most 16) that ends at j,
// lower-cased, and where it starts; "" when the run is longer or there is
// none.
func prevWord(s string, j int) (string, int) {
	k := j
	for k > 0 && j-k <= 16 && isLetter(s[k-1]) {
		k--
	}
	if k == j || j-k > 16 || (k > 0 && nameWordByte(s[k-1])) {
		return "", k
	}
	return asciiLowerStr(s[k:j]), k
}
