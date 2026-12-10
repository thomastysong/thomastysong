// Package privacy decides what leaves the endpoint. Detection always runs
// locally on full content; this package only governs what is written for
// shipping (the outbox) and what is kept in the local ring.
//
// # Profiles
//
//	minimal   (default) detection, inventory, posture, health and summary
//	          records ship; activity goes to the local ring only and is
//	          attached to findings as redacted context (Policy.Context).
//	standard  activity ships too, with field-level redaction: target.command
//	          structurally redacted, target.query dropped, URLs without query
//	          or userinfo, no prompt text, no tool input or output (only
//	          input_keys, lengths rounded up to a power of four, keyed
//	          digests of values of at least 32 characters), process.args
//	          through classify.RedactArgs, with the prompt operands of an
//	          agent's command line replaced by "[WITHHELD:prompt:<n>B]"
//	          (agentargs.go).
//	full      adds prompt text, web search queries, tool input (via
//	          classify.RedactMap) and the head of tool output, all redacted.
//
// In every profile: paths under the acting user's home become "~/...";
// the userinfo of a URL is dropped from URL fields and replaced by a
// marker wherever a URL stands inside other text, written with a literal
// "://", with JSON-escaped slashes (":\/\/") or percent-encoded inside
// another URL ("%3A%2F%2F", "%40") (urluserinfo.go);
// session.transcript is dropped; invalid UTF-8 is replaced and
// labels.lossy=true is set; the encoded line is forced under MaxLine by
// cutting the largest fields first and naming them in "truncated"; and a
// detected secret's value or its unkeyed fingerprint never appears. The
// Privacy field carries the profile name on every record, detection
// context included; context, which always uses the standard field policy,
// also says so in labels.context_policy.
//
// Text an agent types into a running process (labels.command_via=stdin)
// is tool input, not a command line, although it arrives in
// target.command: outside full it is replaced by
// "[WITHHELD:stdin:<n>B]" on activity records, in the local ring and in
// detection context, and shown redacted as a command line only in a
// finding whose rule names the command, or a feature read from it, as
// evidence. In full, and in such a finding, it ships redacted as a command
// line, with every line that is one word (an answer to a prompt, whatever
// characters it holds) replaced by "[WITHHELD:stdin]" unless it is a
// command detection looks for: a path to a script, or a word shellx
// reports a fact for (typed.go).
//
// # Detection context
//
// Context renders the events that preceded a finding so that a case is
// self-contained even in minimal. The records are routed to the detection
// stream (sinks route by kind): Kind "detection", Type TypeContext, with
// labels context_for (the finding's id), context_kind, context_type and
// context_event_id (what the record was), context_policy ("standard"),
// and a new deterministic id, so they never collide with the activity
// record itself or with the context of another finding. Seq and Writer are
// left for the writer to set. Every context record carries context_for:
// Context finds the finding in the slice it is given and ContextFor takes
// its id; without one they return nil (the engine calls ContextFor with
// its per-session ring).
//
// # Structural redaction
//
// Commands are redacted from their structure first and by pattern second
// (see command.go): argument vectors from a word lexer, from
// shellx.Analyze (which also sees inside bash -c, cmd /c, eval, $( ) and
// decoded payloads), from every quoted value, heredoc and comment, and
// from a syntax-blind split go through classify.RedactArgs plus this
// package's own flag table (argrules.go: sshpass -pPW, keytool -storepass,
// sqlcmd -P, ssh-keygen -N, lftp -u user,pw, smbclient -U user%pw,
// schtasks /rp, sqlplus user/pw@db, any --*pass/--*password flag).
// Multi-word rules are handled here: literals piped or here-stringed into
// a consumer that reads a credential from stdin (--password-stdin and its
// kin, sudo -S, passwd, chpasswd, kinit, openssl -pass stdin, vault login
// -), text written into a credential-class file (heredoc, echo, printf,
// tee and Set-Content into .netrc, .pgpass, .env, cloud and package
// credentials, keys), printf arguments a format labels as a password
// ("password=%s"), PowerShell assignments and environment setters
// ($env:X=, Set-Item env:X, [Environment]::SetEnvironmentVariable),
// ConvertTo-SecureString -AsPlainText and net user. The argument-vector
// rules that span several words run on every segment of a command line
// and on process.args alike (argrules.go): htpasswd -b and -nb (the last
// operand), setx /p and setx NAME VALUE under a secret NAME, and gh secret
// set --body/-b.
// Every recovered secret is then searched for in plain, reversed and
// encoded (base64, hex, escapes, UTF-16LE) form; a secret that cannot be
// located reduces the command to program and flag names.
//
// Some credentials have neither a provider format nor a secret name in
// front of them. The flag table also covers curl -b/--cookie strings, jq
// --arg NAME VALUE under a secret NAME, and generated values under a name
// or flag that ends in "key" (STRIPE_KEY=, --key, -k); a last pass over
// command lines, argument vectors, tool input values, configuration
// values and free-text content (literals.go) covers passwords in SQL
// account statements and expect scripts, and generated tokens without
// any label. "Generated" is a test of texture (looksGenerated): base62 or
// base64url text of 24 characters or more (20 under a "key" name) with
// upper case, lower case and digits mixed and no word-like runs. It leaves
// hex digests, commit ids, UUIDs, identifiers, paths, host names and
// base64 of readable text alone, and it is not applied to identifier
// fields (tool-use ids and request ids are generated tokens too). Inside
// text, an identifier with a known public prefix (pi_, ch_, cus_, msg_,
// toolu_, req_) and a labelled digest (after sha1-, sha256-, sha384-,
// sha512- or h1:) are kept. A base64 token that decodes to readable text (UTF-8 or UTF-16LE)
// is not a generated token: the decoded text is checked like any other
// text, at most two encodings deep, and the token is kept when nothing in
// it needs redacting and replaced by an encoded_secret marker otherwise.
// A PowerShell -EncodedCommand payload is decoded and redacted as a
// command line the same way, and replaced when it has no readable
// decoding at all.
//
// Every emitted byte of a command has been seen by every view: at most
// 64 KiB is analysed, and where a view stops early (shellx's command and
// work budgets, the lexer's token cap) the command is cut there and only
// its head is emitted, with a truncation marker. The searches are budgeted
// (secrets x text length): a line with more recovered secrets than the
// budget allows is reduced to the skeleton rather than costing seconds per
// event. The tests push a canary corpus of synthetic credentials through
// every profile and require zero leaks, and report the over-redaction rate
// on a benign corpus.
//
// The redaction of a command line is a pure function of its text and
// dialect hint, and the same text recurs (the hook's pre and post records
// and the transcript twin of one call, detection context, evidence, the
// same build and test commands all session), so results are remembered in
// a bounded LRU keyed by SHA-256 of hint and text (memo.go). An entry
// keeps neither: it records the result as offsets into the text and stores
// only the result's bytes it does not find there (markers, rewritten
// parts), so it never holds a removed value, and a line with nothing to
// redact leaves none of its text in the memo. Within one line, the views
// hand identical argument vectors to the flag rules once. Features' shellx
// parse is not reused: Event.Feat lacks the inline and decoded payload
// texts the redactor re-lexes and does not say which text it was computed
// from. The canary corpus runs both uncached and from the memo and
// requires identical output.
//
// # Secret markers and digests
//
// classify marks a secret as "[REDACTED:<kind>:<fp>]" with an unkeyed
// SHA-256 fingerprint, and producers reduce free text they will not emit
// to "fp:<8 hex>" summaries (hookio's "tool error fp:..." and "denied
// fp:...", otelrecv's error summary). Before anything leaves, both are
// replaced by "hmac=" plus a keyed hash (same value, same digest, within a
// tenant) or removed when there is no key: an unkeyed hash of a short
// password or error message is a dictionary oracle. Likewise every content-derived digest (prompt, tool
// input and output, user-authored asset definitions, the engine's dedup
// key) is HMAC-SHA-256 with the tenant key, truncated to 96 bits, or is
// not emitted. Keys shorter than MinKeyLen bytes are ignored.
//
// Limits of the key, stated plainly: it is present on every endpoint of
// the tenant, so keyed digests and pseudonyms protect against readers of
// the log store and against linkage across tenants, not against someone
// with root on an endpoint. In daemonless mode the hook has no key and
// emits no digests. Pseudonymization covers identity fields, home
// directory paths and the text of a posture check, not other free text
// that happens to contain a name. In a check's text the record's own
// account names are replaced where the text uses them as an account (the
// value of owner=, user= and their kin, a home directory, an "owned by"
// sentence, the whole field; checkname.go): an account named like a
// program, image or directory ("node", "app") does not take the evidence
// with it, and a name that only stands next to such a word ships.
//
// # Exclusions and evidence
//
// Exclusions (path, repository and account globs) are evaluated on
// identity fields only, before any content is processed; Emit drops
// excluded records and Excluded lets callers count them. Detection
// evidence is copied only from a fixed allowlist of non-content fields;
// prompt text and tool output are never evidence outside the full
// profile, whatever a rule asks for (a rule pack must not become a covert
// content search). A field outside the allowlist passes only as a bare
// boolean or number, and only when the rule registry (features) types it
// so: a value that merely parses as a number (an OTP, a card number) is
// content. A field that is asked for but not allowed is reported as
// Withheld, so the request stays visible; stamping rule and bundle
// versions on findings (so such a request is attributable) is the rule
// engine's job, and Emit passes those labels through. Labels are free text
// capped at 256 bytes, except rules_version and rules_hash when their
// value is in the version vocabulary (pack@version list, hex digest):
// those get their own bound (1 KiB, 128 bytes; versionlabel.go), so a
// finding stays attributable at any realistic number of rule packs. No
// string field, these included, exceeds MaxField: an operator who sets it
// below the length of the version string gets it cut and named in
// "truncated".
//
// # Known gaps
//
// Free-text credential detection is heuristic ("my password is x" is not
// found). Text a shell command writes into an ordinary file (not a
// credential file) is redacted by pattern only, so a password in a
// project config file written by heredoc is found only when it is
// labelled ("password=x") or recognisable. A token without a label is
// found only when it looks generated: one made of hex digits only (it
// reads as a digest), one with "." or "/" in it, one shorter than 24
// characters, and the few percent of random tokens that happen to read
// like words (measured by TestLooksGeneratedRates: about 8% at 24
// characters, 3% at 40) are not. The other way round, an opaque random
// identifier that is no credential but looks generated (a Google Drive
// file id, an IPFS CID, a Solana address) is replaced by a high_entropy
// marker that keeps only a keyed fingerprint. Base64 nested more than two
// levels deep, or compressed, is not decoded. A prompt on an
// agent's command line is masked in process.args when the program is
// recognised as an agent (by name, package path, interpreter script,
// "python -m" module or package runner); one started from a script whose
// file name is not the agent's is not recognised, and inside a shell
// command line ("sh -c 'claude -p ...'", target.command) a prompt is a
// command line and ships as one. Typed
// text of several words that is not a command (a passphrase of several
// words, a sentence) is redacted only as a command line where it is
// emitted at all: in full, and in a finding that names it as evidence. A
// secret that is transformed by something the redactor cannot
// decode (compression, encryption, arithmetic) and was never seen
// structurally cannot be found. Windows 8.3 short names of a home
// directory are not rewritten to "~".
package privacy
