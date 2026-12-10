//go:build e2e

package e2e

// TestFluentBitElasticsearchFragment ships records through the unmodified
// deploy/fluent-bit/outputs/elasticsearch.yaml into a real Elasticsearch,
// once into an index made by dynamic mapping and once with the index
// template that is shipped next to the fragment. The records carry what an
// agent or an operator controls: key names under labels and tool.input,
// and, in a third run with the template, a date-shaped shell command as
// the first value the index sees.
//
// Gated by HAWKBELL_E2E_FLUENTBIT=1 and HAWKBELL_E2E_ELASTICSEARCH=<image>
// (an Elasticsearch 8 image that is present locally; the test never pulls).
// Elasticsearch gets 1.5 GB of memory and keeps its data on a tmpfs.
//
//	HAWKBELL_E2E_FLUENTBIT=1 HAWKBELL_E2E_ELASTICSEARCH=docker.elastic.co/elasticsearch/elasticsearch:8.15.3 \
//	  go test -tags e2e ./test/e2e -run FluentBitElasticsearch -v

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// esCAName is the common name of the test CA, its whole subject.
const esCAName = "hawkbell e2e test CA"

// esCAHashName is the file name under which OpenSSL looks up the test CA
// in a certificate directory: the first four bytes, little-endian, of the
// SHA-1 of the subject in OpenSSL's canonical form (lower case, single
// spaces, UTF-8, without the outer sequence), then ".0". Checked against
// `openssl x509 -subject_hash` for this name.
func esCAHashName(t *testing.T) string {
	t.Helper()
	type atv struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"utf8"`
	}
	cn := strings.ToLower(strings.Join(strings.Fields(esCAName), " "))
	b, err := asn1.MarshalWithParams([]atv{{asn1.ObjectIdentifier{2, 5, 4, 3}, cn}}, "set")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(b)
	return fmt.Sprintf("%08x.0", binary.LittleEndian.Uint32(sum[:4]))
}

// esCerts writes a throw-away CA and a server certificate for localhost,
// made at run time, and returns the directory and the CA pool.
func esCerts(t *testing.T) (dir string, pool *x509.CertPool) {
	t.Helper()
	dir = t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(tmpl, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey, []byte) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		signer := key
		if parent == nil {
			parent = tmpl
		} else {
			signer = parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	now := time.Now()
	ca, caKey, caPEM := mk(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: esCAName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, nil)
	_, key, certPEM := mk(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, caKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// 0644: Elasticsearch reads them as its own uid through a bind mount.
	for name, b := range map[string][]byte{
		"ca.pem": caPEM, "server.pem": certPEM,
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pool = x509.NewCertPool()
	pool.AddCert(ca)
	return dir, pool
}

// elastic is a single-node Elasticsearch on the loopback interface.
type elastic struct {
	t    *testing.T
	port int
	pass string
	c    *http.Client
}

func startElasticsearch(t *testing.T, img, certs string, pool *x509.CertPool) *elastic {
	t.Helper()
	pw := make([]byte, 12)
	if _, err := rand.Read(pw); err != nil {
		t.Fatal(err)
	}
	es := &elastic{t: t, port: freePort(t), pass: hex.EncodeToString(pw),
		c: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool}}}}
	name := fmt.Sprintf("hawkbell-e2e-es-%d", time.Now().UnixNano())
	const conf = "/usr/share/elasticsearch/config/certs/"
	out, err := exec.Command("docker", "run", "-d", "--name", name, "--network", "host", "-m", "1500m",
		"--tmpfs", "/usr/share/elasticsearch/data:rw,uid=1000,gid=0,mode=0775,size=300m",
		"--tmpfs", "/usr/share/elasticsearch/logs:rw,uid=1000,gid=0,mode=0775,size=64m",
		"--tmpfs", "/tmp:rw,size=128m",
		"-e", "discovery.type=single-node", "-e", "ES_JAVA_OPTS=-Xms512m -Xmx512m",
		"-e", fmt.Sprintf("http.port=%d", es.port), "-e", fmt.Sprintf("transport.port=%d", freePort(t)), "-e", "network.host=127.0.0.1",
		"-e", "xpack.security.enabled=true", "-e", "ELASTIC_PASSWORD="+es.pass,
		"-e", "xpack.security.http.ssl.enabled=true",
		"-e", "xpack.security.http.ssl.certificate="+conf+"server.pem", "-e", "xpack.security.http.ssl.key="+conf+"server.key",
		"-e", "xpack.security.transport.ssl.enabled=false", "-e", "xpack.ml.enabled=false",
		"-e", "ingest.geoip.downloader.enabled=false", "-e", "cluster.routing.allocation.disk.threshold_enabled=false",
		"-v", certs+":"+strings.TrimSuffix(conf, "/")+":ro", img).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run %s: %v %s", img, err, out)
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	waitFor(t, 4*time.Minute, func() bool {
		code, b := es.do("GET", "/", nil)
		return code == 200 && bytes.Contains(b, []byte("cluster_uuid"))
	}, func() string {
		l, _ := exec.Command("docker", "logs", "--tail", "30", name).CombinedOutput()
		return "Elasticsearch did not come up:\n" + string(l)
	})
	return es
}

// do sends one request; a transport error is status 0.
func (es *elastic) do(method, path string, body []byte) (int, []byte) {
	req, err := http.NewRequest(method, fmt.Sprintf("https://localhost:%d%s", es.port, path), bytes.NewReader(body))
	if err != nil {
		es.t.Fatal(err)
	}
	req.SetBasicAuth("elastic", es.pass)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := es.c.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, b
}

// ids returns the document ids in the hawkbell index.
func (es *elastic) ids() map[string]bool {
	es.do("POST", "/hawkbell/_refresh", nil)
	_, b := es.do("POST", "/hawkbell/_search?size=5000&_source=false", []byte(`{"query":{"match_all":{}}}`))
	var r struct {
		Hits struct {
			Hits []struct {
				ID string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	json.Unmarshal(b, &r)
	out := map[string]bool{}
	for _, h := range r.Hits.Hits {
		out[h.ID] = true
	}
	return out
}

// mapping returns the number of mapped fields of the hawkbell index (object
// fields, leaves and multi-fields) and the type of each top-level property.
func (es *elastic) mapping() (fields int, types map[string]string) {
	_, b := es.do("GET", "/hawkbell/_mapping", nil)
	var r map[string]struct {
		Mappings map[string]any `json:"mappings"`
	}
	json.Unmarshal(b, &r)
	var count func(m map[string]any) int
	count = func(m map[string]any) int {
		n := 0
		props, _ := m["properties"].(map[string]any)
		for _, v := range props {
			vm, _ := v.(map[string]any)
			sub, _ := vm["fields"].(map[string]any)
			n += 1 + count(vm) + len(sub)
		}
		return n
	}
	types = map[string]string{}
	props, _ := r["hawkbell"].Mappings["properties"].(map[string]any)
	for k, v := range props {
		vm, _ := v.(map[string]any)
		types[k], _ = vm["type"].(string)
	}
	return count(r["hawkbell"].Mappings), types
}

// fbProblems keeps the warning and error lines of a Fluent Bit log, the
// first few of each distinct text.
func fbProblems(logs string) string {
	var out []string
	seen := map[string]int{}
	for _, l := range strings.Split(logs, "\n") {
		if !strings.Contains(l, "[error]") && !strings.Contains(l, "[ warn]") {
			continue
		}
		key := l
		if i := strings.Index(l, "] ["); i >= 0 {
			key = l[i:]
		}
		if len(key) > 60 {
			key = key[:60]
		}
		if seen[key]++; seen[key] <= 2 && len(out) < 12 {
			out = append(out, ctrClip(l, 600))
		}
	}
	return strings.Join(out, "\n")
}

// esRecords is the body of records the test ships: findings, health and
// summaries around activity whose key names differ from record to record.
func esRecords(base time.Time) (evs []*event.Event, findings []string) {
	n := 0
	add := func(kind event.Kind) *event.Event {
		e := mkEvent(kind, n, base.Add(time.Duration(n)*time.Millisecond))
		n++
		evs = append(evs, e)
		if kind == event.KindDetection {
			findings = append(findings, e.ID)
		}
		return e
	}
	// A finding whose tool input, labels and evidence have an empty key
	// name.
	e := add(event.KindDetection)
	e.Labels = map[string]string{"": "x", "team": "blue"}
	e.Tool = &event.Tool{Name: "Bash", Input: map[string]any{"": "x", "command": "echo"}}
	e.Detection.Evidence = map[string]string{"": "x", "target.command": "echo"}
	// 120 tool calls, each with 16 label keys and 16 argument names no
	// other record has.
	for i := 0; i < 120; i++ {
		e := add(event.KindActivity)
		e.Labels = map[string]string{}
		e.Tool = &event.Tool{Name: "Bash", Input: map[string]any{"command": "echo"}}
		for k := 0; k < 16; k++ {
			key := fmt.Sprintf("s%d_%04d", i, k)
			e.Labels[key] = "1"
			e.Tool.Input[key] = 1
		}
	}
	// One argument name with a number in one call and an object in the next.
	e = add(event.KindActivity)
	e.Tool = &event.Tool{Name: "Edit", Input: map[string]any{"limit": 5}}
	e = add(event.KindActivity)
	e.Tool = &event.Tool{Name: "Edit", Input: map[string]any{"limit": map[string]any{"lines": 5}}}
	// A value longer than the longest term the index can hold (32,766
	// bytes). The daemon cuts string fields at 4 KiB, so its own records
	// stay far below; the template must not depend on that.
	e = add(event.KindActivity)
	e.Tool = &event.Tool{Name: "Write", Input: map[string]any{"content": strings.Repeat("long value ", 4000)}}
	for i := 0; i < 2; i++ {
		e := add(event.KindHealth)
		e.Health.Counters = map[string]uint64{"outbox.written": 7, "detections": uint64(i)}
	}
	// What must still arrive after all of the above.
	for i := 0; i < 2; i++ {
		e := add(event.KindSummary)
		e.Summary.ToolCalls = map[string]int{"shell": i + 1, "mcp": 1}
		add(event.KindDetection)
	}
	return evs, findings
}

func TestFluentBitElasticsearchFragment(t *testing.T) {
	requireFluentBit(t)
	img := os.Getenv("HAWKBELL_E2E_ELASTICSEARCH")
	if img == "" {
		t.Skip("set HAWKBELL_E2E_ELASTICSEARCH to an Elasticsearch 8 image that is present locally")
	}
	if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
		t.Skipf("image %s not available: %v", img, err)
	}
	root := repoRoot(t)
	fragment, err := os.ReadFile(filepath.Join(root, "deploy", "fluent-bit", "outputs", "elasticsearch.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	template, err := os.ReadFile(filepath.Join(root, "deploy", "fluent-bit", "outputs", "elasticsearch-index-template.json"))
	if err != nil {
		t.Fatal(err)
	}
	certs, pool := esCerts(t)
	es := startElasticsearch(t, img, certs, pool)
	_, b := es.do("GET", "/", nil)
	var info struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	json.Unmarshal(b, &info)

	evs, findings := esRecords(time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond))

	// ship runs Fluent Bit with the shipped inputs and the fragment as it
	// is over an outbox holding recs, until done says so or the time is up,
	// and returns the output's counters.
	ship := func(t *testing.T, recs []*event.Event, wait time.Duration, done func(m map[string]float64) bool) (map[string]float64, string) {
		port := freePort(t)
		fb := newFluentBitWith(t, fbOptions{outputs: string(fragment), apiPort: port})
		writeEvents(t, fb.outbox, recs)
		out, err := exec.Command("docker", "run", "-d", "--name", fb.name, "--network", "host",
			"-v", fb.cfg+":/cfg:ro", "-v", fb.outbox+":/outbox:ro", "-v", fb.state+":/state",
			// The fragment verifies the server certificate, so the test
			// CA goes where Fluent Bit's OpenSSL looks for trusted ones.
			"-v", filepath.Join(certs, "ca.pem")+":/etc/ssl/certs/"+esCAHashName(t)+":ro",
			"-e", "HAWKBELL_OUTBOX=/outbox", "-e", "HAWKBELL_FLB_DB=/state",
			"-e", "ES_HOST=localhost", "-e", fmt.Sprintf("ES_PORT=%d", es.port), "-e", "ES_USER=elastic", "-e", "ES_PASSWORD="+es.pass,
			image, "/fluent-bit/bin/fluent-bit", "-c", "/cfg/main.yaml").CombinedOutput()
		if err != nil {
			t.Fatalf("docker run: %v %s", err, out)
		}
		var m map[string]float64
		deadline := time.Now().Add(wait)
		for time.Now().Before(deadline) {
			time.Sleep(time.Second)
			if code, _, err := apiGet(port, "/api/v1/metrics"); err != nil || code != 200 {
				continue
			}
			m = outputMetrics(t, port, "hawkbell_es")
			if done(m) {
				break
			}
		}
		logs := fb.logs()
		fb.kill(false)
		if m == nil {
			t.Fatalf("Fluent Bit's API never answered:\n%s", ctrClip(logs, 4000))
		}
		return m, logs
	}
	arrived := func() (n int, got map[string]bool) {
		got = es.ids()
		for _, e := range evs {
			if got[e.ID] {
				n++
			}
		}
		return n, got
	}

	// Control: what the fragment does when the index is made by dynamic
	// mapping. If this stops failing, Elasticsearch or the records changed
	// and the second subtest proves nothing.
	t.Run("without the index template", func(t *testing.T) {
		m, logs := ship(t, evs, 60*time.Second, func(m map[string]float64) bool { return m["retries"] >= 3 })
		n, _ := arrived()
		fields, types := es.mapping()
		if n == len(evs) {
			t.Fatalf("all %d records arrived without the template: the control does not reproduce the failure", n)
		}
		if n == 0 {
			t.Fatalf("no record arrived at all: Fluent Bit does not reach Elasticsearch, so this run shows nothing about mappings\n%s", fbProblems(logs))
		}
		if m["retries"] < 3 || m["dropped_records"] != 0 || m["retries_failed"] != 0 {
			t.Fatalf("want the output retrying with nothing dropped, got %v\n%s", m, fbProblems(logs))
		}
		// The condition `hawkbell doctor` warns on (shipper.retrying).
		if m["retried_records"] <= m["proc_records"] {
			t.Errorf("retried_records %v is not above proc_records %v: doctor would not warn", m["retried_records"], m["proc_records"])
		}
		t.Logf("EVIDENCE Elasticsearch %s, no template: %d of %d records arrived; index has %d fields, labels mapped as %q; output: proc_records=%v retries=%v retried_records=%v dropped_records=%v retries_failed=%v",
			info.Version.Number, n, len(evs), fields, types["labels"], m["proc_records"], m["retries"], m["retried_records"], m["dropped_records"], m["retries_failed"])
	})

	t.Run("with the index template", func(t *testing.T) {
		es.do("DELETE", "/hawkbell", nil)
		if code, b := es.do("PUT", "/_index_template/hawkbell", template); code != 200 {
			t.Fatalf("installing the template: %d %s", code, b)
		}
		m, logs := ship(t, evs, 90*time.Second, func(m map[string]float64) bool { return int(m["proc_records"]) >= len(evs) })
		n, got := arrived()
		fields, types := es.mapping()
		if n != len(evs) {
			t.Fatalf("%d of %d records arrived with the template; output %v\n%s", n, len(evs), m, fbProblems(logs))
		}
		for _, id := range findings {
			if !got[id] {
				t.Errorf("finding %s did not arrive", id)
			}
		}
		if m["dropped_records"] != 0 || m["retries_failed"] != 0 || m["retried_records"] > m["proc_records"] {
			t.Errorf("output counters after a clean delivery: %v", m)
		}
		if types["labels"] != "flattened" {
			t.Errorf("labels is mapped as %q, want flattened", types["labels"])
		}
		if fields >= 200 {
			t.Errorf("the index has %d fields: key names still become fields", fields)
		}
		// Labels, tool arguments and evidence can still be searched by
		// key, and the objects the sensor names itself are still numbers.
		for _, q := range []string{
			`{"query":{"term":{"labels.s7_0003":"1"}}}`,
			`{"query":{"term":{"labels.team":"blue"}}}`,
			`{"query":{"term":{"tool.input.s7_0003":"1"}}}`,
			`{"query":{"term":{"detection.evidence.target_command":"echo"}}}`,
			`{"query":{"range":{"summary.tool_calls.shell":{"gte":2}}}}`,
			`{"query":{"range":{"health.counters.detections":{"gte":1}}}}`,
		} {
			_, b := es.do("POST", "/hawkbell/_search?size=0", []byte(q))
			var r struct {
				Hits struct {
					Total struct {
						Value int `json:"value"`
					} `json:"total"`
				} `json:"hits"`
			}
			json.Unmarshal(b, &r)
			if r.Hits.Total.Value != 1 {
				t.Errorf("query %s found %d records, want 1: %s", q, r.Hits.Total.Value, ctrClip(string(b), 400))
			}
		}
		t.Logf("EVIDENCE Elasticsearch %s, template installed: %d of %d records arrived (%d findings); index has %d fields, labels mapped as %q; output: proc_records=%v retries=%v retried_records=%v dropped_records=%v",
			info.Version.Number, n, len(evs), len(findings), fields, types["labels"], m["proc_records"], m["retries"], m["retried_records"], m["dropped_records"])
	})

	// The first value an index sees in a string field the template does not
	// map fixes the field's type. With date detection on, an agent's shell
	// command "2026-12-10" made target.command a date, and every later
	// record with an ordinary command there, a finding included, was
	// refused and sent again for good. The template turns it off. The
	// date-shaped record is shipped and indexed on its own first, so that
	// it is the first value the index sees.
	t.Run("with the index template, a date-shaped first value", func(t *testing.T) {
		es.do("DELETE", "/hawkbell", nil)
		if code, b := es.do("PUT", "/_index_template/hawkbell", template); code != 200 {
			t.Fatalf("installing the template: %d %s", code, b)
		}
		base := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Millisecond)
		first := mkEvent(event.KindActivity, 1000, base)
		first.Target = &event.Target{Command: "2026-12-10", Query: "2026-12-11"}
		m, logs := ship(t, []*event.Event{first}, 60*time.Second, func(m map[string]float64) bool { return m["proc_records"] >= 1 })
		if !es.ids()[first.ID] {
			t.Fatalf("the record with a date-shaped command did not arrive; output %v\n%s", m, fbProblems(logs))
		}
		firstTypes := map[string]string{}
		for _, f := range []string{"target.command", "target.query"} {
			firstTypes[f] = es.fieldType(f)
		}
		finding := mkEvent(event.KindDetection, 1001, base.Add(time.Second))
		finding.Target = &event.Target{Command: "echo hello"}
		later := mkEvent(event.KindActivity, 1002, base.Add(2*time.Second))
		later.Target = &event.Target{Command: "ls -la", Query: "how to list files"}
		next := []*event.Event{finding, later}
		// Done when both are delivered, or once the output has retried a
		// few times (the failure: refused, and sent again for good).
		m, logs = ship(t, next, 60*time.Second, func(m map[string]float64) bool {
			return int(m["proc_records"]) >= len(next) || m["retries"] >= 3
		})
		got := es.ids()
		for _, e := range next {
			if !got[e.ID] {
				t.Errorf("%s with target.command %q was not indexed after a date-shaped first value; output %v\n%s", e.Kind, e.Target.Command, m, fbProblems(logs))
			}
		}
		types := map[string]string{}
		for _, f := range []string{"target.command", "target.query"} {
			types[f] = es.fieldType(f)
			if types[f] == "date" || firstTypes[f] == "date" {
				t.Errorf("%s is mapped as a date (after the first record %q, now %q)", f, firstTypes[f], types[f])
			}
		}
		if m["dropped_records"] != 0 || m["retries_failed"] != 0 || m["retried_records"] > m["proc_records"] {
			t.Errorf("output counters after the second delivery: %v", m)
		}
		t.Logf("EVIDENCE Elasticsearch %s, template installed, first record target.command %q target.query %q: mapped as %v; then a finding (echo hello) and an activity record (ls -la): %d of %d indexed, mapped as %v; output: proc_records=%v retries=%v retried_records=%v dropped_records=%v",
			info.Version.Number, first.Target.Command, first.Target.Query, firstTypes, len(next)-countMissing(got, next), len(next), types, m["proc_records"], m["retries"], m["retried_records"], m["dropped_records"])
	})
}

// fieldType is the mapped type of one field of the hawkbell index, by its
// dotted path; "" when it is not mapped.
func (es *elastic) fieldType(path string) string {
	_, b := es.do("GET", "/hawkbell/_mapping/field/"+path, nil)
	var r map[string]struct {
		Mappings map[string]struct {
			Mapping map[string]struct {
				Type string `json:"type"`
			} `json:"mapping"`
		} `json:"mappings"`
	}
	json.Unmarshal(b, &r)
	return r["hawkbell"].Mappings[path].Mapping[path[strings.LastIndex(path, ".")+1:]].Type
}

// countMissing counts the records of evs whose id is not in got.
func countMissing(got map[string]bool, evs []*event.Event) int {
	n := 0
	for _, e := range evs {
		if !got[e.ID] {
			n++
		}
	}
	return n
}
