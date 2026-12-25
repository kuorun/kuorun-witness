package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

var staging = config.Deployment{Stage: config.Staging, Log: "agents.example/support"}

// neighbour is a witness of the journal that a test can stop.
type neighbour struct {
	name string
	keys []string
	url  string
	down atomic.Bool
	last atomic.Pointer[string] // Last body that it received.
}

func newNeighbour(t *testing.T, name, logKey string) *neighbour {
	t.Helper()
	cfg, root := testkit.Config(), filepath.Join(t.TempDir(), name)
	cfg.Deployment = staging
	n := &neighbour{name: name, keys: testkit.Keys(t, testkit.Must(custody.CreateHybrid(staging, root, name, logKey)))}
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	server := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if n.down.Load() {
			out.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.ServeHTTP(out, r)
	}))
	t.Cleanup(func() { server.Close(); w.Close() })
	n.url = server.URL
	return n
}

// created makes a journal that needs the cosignatures of its witnesses.
func created(t *testing.T, names ...string) (dir string, trust policy.Policy, witnesses []*neighbour) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "journal")
	key := testkit.Must(Create(dir, staging))
	trust = policy.Policy{Stage: staging.Stage, Log: key, Threshold: len(names), QuorumPostQuantum: len(names), QuorumBoth: len(names), Organizations: map[string][]string{}}
	n := network{Policy: trust}
	for _, name := range names {
		w := newNeighbour(t, name, key)
		witnesses = append(witnesses, w)
		trust.Organizations[name] = w.keys
		n.Witnesses = append(n.Witnesses, Witness{Name: name, URL: w.url})
	}
	if len(names) > 0 {
		put(t, filepath.Join(dir, networkFile), testkit.Must(json.Marshal(n)))
	}
	return dir, trust, witnesses
}

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func opened(t *testing.T, dir string) *Journal {
	t.Helper()
	j, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func add(t *testing.T, j *Journal, format string, a ...any) Receipt {
	t.Helper()
	r, err := j.Add(t.Context(), fmt.Appendf(nil, format, a...))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func today(j *Journal) string { return filepath.Join(j.records.dir, j.records.name) }

func TestProveOneAction(t *testing.T) {
	dir, trust, _ := created(t, "atlas", "harbour")
	j := opened(t, dir)
	defer j.Close()
	for i := range 5 {
		if r := add(t, j, `{"tool":"refund","amount":%d}`, i); r.Index != uint64(i) {
			t.Fatal(r)
		}
	}
	if _, err := Prove(dir, 3); err == nil || !strings.Contains(err.Error(), "waits") {
		t.Fatal("a proof before the cosignatures", err)
	}
	j.round(t.Context())
	add(t, j, `{"tool":"refund","amount":1e400,"note":"<b>á</b>"}`)
	j.round(t.Context())
	first, last := testkit.Must(Prove(dir, 3)), testkit.Must(Prove(dir, 5))
	if !strings.HasPrefix(string(first.Checkpoint), staging.Log+"\n5\n") || !strings.HasPrefix(string(last.Checkpoint), staging.Log+"\n6\n") {
		t.Fatal("not the first checkpoint that has the record")
	}
	for text, want := range map[string]string{first.String(): `{"amount":3,"tool":"refund"}`, last.String(): `{"amount":1e400,"note":"<b>á</b>","tool":"refund"}`} {
		v, err := testkit.Must(ParseProof([]byte(text))).Verify(trust, time.Now().AddDate(3, 0, 0))
		if err != nil || string(v.Event) != want || v.Log != staging.Log || time.Since(v.Witnessed) > time.Minute || v.Written == "" {
			t.Fatal(v, err)
		}
	}

	good := first.String()
	record := string(first.Record)
	for name, bad := range map[string]Proof{
		"another record":   {last.Record, first.Index, first.Hashes, first.Checkpoint},
		"another number":   {first.Record, 2, first.Hashes, first.Checkpoint},
		"another tree":     {first.Record, first.Index, first.Hashes, last.Checkpoint},
		"fewer hashes":     {first.Record, first.Index, first.Hashes[1:], first.Checkpoint},
		"altered event":    {[]byte(strings.Replace(record, `"amount":3`, `"amount":4`, 1)), first.Index, first.Hashes, first.Checkpoint},
		"without the log":  {first.Record, first.Index, first.Hashes, []byte(strings.Replace(string(first.Checkpoint), "\n5\n", "\n6\n", 1))},
		"one witness less": {first.Record, first.Index, first.Hashes, first.Checkpoint[:bytes.LastIndex(first.Checkpoint[:len(first.Checkpoint)-1], []byte("\n"))+1]},
	} {
		if v, err := bad.Verify(trust, time.Now()); err == nil {
			t.Error(name, v)
		}
	}
	for name, bad := range map[string]string{
		"header":        strings.Replace(good, "@v1", "@v2", 1),
		"no record":     strings.Replace(good, "extra ", "other ", 1),
		"leading zero":  strings.Replace(good, "index 3", "index 03", 1),
		"negative":      strings.Replace(good, "index 3", "index -3", 1),
		"not canonical": strings.Replace(good, "extra ey", "extra  ey", 1),
		"line ends":     strings.ReplaceAll(good, "\n", "\r\n"),
		"short hash":    strings.Replace(good, "index 3\n", "index 3\nAAAA\n", 1),
		"empty":         "",
	} {
		if _, err := ParseProof([]byte(bad)); err == nil {
			t.Error("accepted a proof with", name)
		}
	}
	other := trust
	other.Organizations = map[string][]string{"atlas": trust.Organizations["atlas"]}
	if _, err := first.Verify(other, time.Now()); err == nil {
		t.Error("accepted without the witnesses of the policy")
	}
}

func TestRestart(t *testing.T) {
	dir, trust, _ := created(t, "atlas")
	j := opened(t, dir)
	if _, err := Open(dir); err == nil {
		t.Fatal("two processes in the same journal")
	}
	add(t, j, `{"n":0}`)
	j.round(t.Context())
	add(t, j, `{"n":1}`)
	add(t, j, `{"n":2}`)
	j.Close() // Without a signature for the last two.
	j = opened(t, dir)
	defer j.Close()
	if r := add(t, j, `{"n":3}`); r.Index != 3 {
		t.Fatal(r)
	}
	j.round(t.Context())
	for i := range uint64(4) {
		v, err := testkit.Must(Prove(dir, i)).Verify(trust, time.Now())
		if err != nil || string(v.Event) != fmt.Sprintf(`{"n":%d}`, i) {
			t.Fatal(i, v, err)
		}
	}
	if r := testkit.Must(Check(dir, nil)); r.Signed != 4 || r.Intact != 4 || len(r.Damaged) != 0 {
		t.Fatal(r)
	}
}

// A process that dies while it writes leaves part of a line, or lines that the
// disk never received. Nobody was told that they were stored.
func TestUnfinishedWrite(t *testing.T) {
	for name, rest := range map[string]string{
		"part of a line": `{"index":2,"time":"2026`,
		"zeros":          strings.Repeat("\x00", 900),
		"lost page":      strings.Repeat("\x00", 200) + "\n" + `{"index":3,"time":"","salt":"","event":{}}` + "\n",
		"another number": `{"index":7,"time":"","salt":"","event":{}}` + "\n",
	} {
		dir, _, _ := created(t, "atlas")
		j := opened(t, dir)
		add(t, j, `{"n":0}`)
		j.round(t.Context())
		add(t, j, `{"n":1}`)
		path := today(j)
		j.Close()
		whole := testkit.Must(os.ReadFile(path))
		put(t, path, append(whole, rest...))
		j = opened(t, dir)
		if r := add(t, j, `{"n":2}`); r.Index != 2 {
			t.Fatal(name, r)
		}
		j.round(t.Context())
		if r, err := Check(dir, nil); err != nil || r.Intact != 3 || len(r.Damaged) != 0 {
			t.Fatal(name, r, err)
		}
		left := testkit.Must(filepath.Glob(filepath.Join(dir, recordsDir, "unfinished-*")))
		if len(left) != 1 || string(testkit.Must(os.ReadFile(left[0]))) != rest {
			t.Fatal(name, "was not kept", left)
		}
		j.Close()
	}
}

// Whoever changes the files later cannot hide it.
func TestAlteredRecords(t *testing.T) {
	prepared := func() (dir, path string, lines []string) {
		dir, _, _ = created(t, "atlas")
		j := opened(t, dir)
		for i := range 6 {
			add(t, j, `{"n":%d}`, i)
		}
		j.round(t.Context())
		path = today(j)
		j.Close()
		return dir, path, strings.SplitAfter(string(testkit.Must(os.ReadFile(path))), "\n")
	}
	for name, change := range map[string]struct {
		lines func(l []string) []string
		want  string
	}{
		"changed": {func(l []string) []string { l[2] = strings.Replace(l[2], `"n":2`, `"n":9`, 1); return l }, "record 2 has changed"},
		"removed": {func(l []string) []string { return append(l[:2:2], l[3:]...) }, "1 records are missing before line 3"},
		"swapped": {func(l []string) []string { l[1], l[2] = l[2], l[1]; return l }, "is not a record"},
		"garbage": {func(l []string) []string { l[4] = "garbage\n"; return l }, "line 5 is not a record"},
		"cut":     {func(l []string) []string { return l[:4] }, "the last records are missing"},
	} {
		dir, path, lines := prepared()
		put(t, path, []byte(strings.Join(change.lines(lines), "")))
		if r, err := Check(dir, nil); err != nil || !strings.Contains(strings.Join(r.Damaged, "\n"), change.want) {
			t.Error(name, r, err)
		}
		if name == "changed" {
			if _, err := Prove(dir, 2); err == nil || !strings.Contains(err.Error(), "changed") {
				t.Error("proof of a changed record", err)
			}
		}
		if name == "cut" {
			if j, err := Open(dir); err == nil {
				j.Close()
				t.Error("continued without the last signed records")
			}
		}
	}

	dir, _, _ := prepared()
	hashes := testkit.Must(os.ReadFile(filepath.Join(dir, hashesFile)))
	for name, bad := range map[string][]byte{"changed": append([]byte{hashes[0] ^ 1}, hashes[1:]...), "cut": hashes[:100], "empty": nil} {
		put(t, filepath.Join(dir, hashesFile), bad)
		if j, err := Open(dir); err == nil {
			j.Close()
			t.Error("opened with hashes", name)
		}
		if _, err := Check(dir, nil); err == nil {
			t.Error("checked with hashes", name)
		}
	}
}

// The key of the log is enough to write another history, but not to have it
// cosigned, nor to match a checkpoint that was kept elsewhere.
func TestHistoryWrittenAgain(t *testing.T) {
	dir, _, _ := created(t, "atlas")
	copied := filepath.Join(t.TempDir(), "copy")
	j := opened(t, dir)
	add(t, j, `{"n":0}`)
	j.round(t.Context())
	j.Close()
	if err := os.CopyFS(copied, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	j = opened(t, dir)
	add(t, j, `{"n":1}`)
	add(t, j, `{"n":2}`)
	j.round(t.Context())
	published := []byte(j.signed.Note)
	j.Close()

	other := opened(t, copied)
	add(t, other, `{"n":"another"}`)
	other.round(t.Context())
	if other.quorum.Load() != 1 {
		t.Fatal("the witness signed an older copy")
	}
	if _, err := Check(copied, published); err == nil || !strings.Contains(err.Error(), "old copy") {
		t.Fatal(err)
	}
	add(t, other, `{"n":"more"}`)
	add(t, other, `{"n":"even more"}`)
	other.round(t.Context())
	if other.quorum.Load() != 1 || testkit.Get(other.Handler(), "/metrics").Body.String() == "" {
		t.Fatal("the witness signed another history")
	}
	if _, err := Check(copied, published); err == nil || !strings.Contains(err.Error(), "written again") {
		t.Fatal(err)
	}
	if _, err := Prove(copied, 1); err == nil {
		t.Fatal("proof of a record without cosignatures")
	}
	other.Close()
	if r := testkit.Must(Check(dir, published)); r.Intact != 3 {
		t.Fatal(r)
	}
	if _, err := Check(dir, []byte(testkit.NewLog(staging.Log).Checkpoint(1, make([]byte, 32)))); err == nil {
		t.Fatal("checkpoint of another key")
	}
}

// Records wait while the policy is not met, and the first round that meets it
// covers them all.
func TestWitnessesThatFail(t *testing.T) {
	dir, trust, witnesses := created(t, "atlas", "harbour")
	j := opened(t, dir)
	defer j.Close()
	witnesses[1].down.Store(true)
	add(t, j, `{"n":0}`)
	j.round(t.Context())
	add(t, j, `{"n":1}`)
	j.round(t.Context())
	if j.quorum.Load() != 0 || j.waiting() == 0 || testkit.Get(j.Handler(), "/readyz").Code != 204 {
		t.Fatal("quorum without a witness, or too early to say so")
	}
	j.mu.Lock()
	j.oldest = j.oldest.Add(-waitLimit)
	j.mu.Unlock()
	if testkit.Get(j.Handler(), "/readyz").Code != 503 {
		t.Fatal("records that wait do not show")
	}
	witnesses[1].down.Store(false)
	j.round(t.Context())
	if j.quorum.Load() != 2 || j.waiting() != 0 || testkit.Get(j.Handler(), "/readyz").Code != 204 {
		t.Fatal("not recovered")
	}
	if _, err := testkit.Must(Prove(dir, 0)).Verify(trust, time.Now()); err != nil {
		t.Fatal(err)
	}
	metrics := testkit.Get(j.Handler(), "/metrics").Body.String()
	for _, want := range []string{"kuorun_journal_records 2\n", "kuorun_journal_witnessed_records 2\n", `accepted_total{witness="atlas"} 3`, `failed_total{witness="harbour"} 2`} {
		if !strings.Contains(metrics, want) {
			t.Error("missing", want, metrics)
		}
	}
	// Without news there is nothing to submit.
	j.round(t.Context())
	if !strings.Contains(testkit.Get(j.Handler(), "/metrics").Body.String(), `accepted_total{witness="atlas"} 3`) {
		t.Fatal("submitted the same checkpoint again")
	}
}

// A witness that answers something else only loses its own vote.
func TestStrangeReplies(t *testing.T) {
	dir, trust, witnesses := created(t, "atlas", "harbour")
	strange := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "— harbour %s\n\n— atlas AAAA\n<html>", strings.Repeat("A", 100))
	}))
	defer strange.Close()
	n := network{Policy: trust, Witnesses: []Witness{{Name: "strange", URL: strange.URL}, {Name: "atlas", URL: witnesses[0].url}, {Name: "again", URL: witnesses[0].url}, {Name: "harbour", URL: witnesses[1].url}}}
	put(t, filepath.Join(dir, networkFile), testkit.Must(json.Marshal(n)))
	j := opened(t, dir)
	defer j.Close()
	add(t, j, `{}`)
	j.round(t.Context())
	if j.quorum.Load() != 1 {
		t.Fatal("one strange answer stopped the rest")
	}
}

func TestNetworkFile(t *testing.T) {
	dir, trust, witnesses := created(t, "atlas")
	path := filepath.Join(dir, networkFile)
	good := testkit.Must(os.ReadFile(path))
	j := opened(t, dir)
	defer j.Close()
	other := trust
	other.Log = testkit.NewLog(staging.Log).Key
	for name, bad := range map[string][]byte{
		"another log":  testkit.Must(json.Marshal(network{Policy: other, Witnesses: []Witness{{Name: "atlas", URL: witnesses[0].url}}})),
		"no witnesses": testkit.Must(json.Marshal(network{Policy: trust})),
		"plain HTTP":   testkit.Must(json.Marshal(network{Policy: trust, Witnesses: []Witness{{Name: "atlas", URL: "http://example.org"}}})),
		"repeated":     testkit.Must(json.Marshal(network{Policy: trust, Witnesses: []Witness{{Name: "a", URL: witnesses[0].url}, {Name: "a", URL: witnesses[0].url}}})),
		"misspelled":   bytes.Replace(good, []byte("QuorumBoth"), []byte("QuorumBoht"), 1),
		"empty":        nil,
	} {
		put(t, path, bad)
		if j.Reload() == nil {
			t.Error("accepted", name)
		}
	}
	add(t, j, `{}`)
	j.round(t.Context())
	put(t, path, good)
	j.round(t.Context())
	put(t, path, nil)
	add(t, j, `{}`)
	j.round(t.Context()) // The last valid file continues.
	if j.quorum.Load() != 2 {
		t.Fatal(j.quorum.Load())
	}
	if p, err := ParsePolicy(good); err != nil || p.Log != trust.Log {
		t.Fatal("policy inside the network file", err)
	}
	if p, err := ParsePolicy(testkit.Must(json.Marshal(trust))); err != nil || p.Log != trust.Log {
		t.Fatal("policy on its own", err)
	}
}

func TestManyWriters(t *testing.T) {
	dir, _, _ := created(t, "atlas")
	j := opened(t, dir)
	defer j.Close()
	const writers, each = 40, 25
	var group sync.WaitGroup
	seen := make([]atomic.Pointer[string], writers*each)
	for w := range writers {
		group.Go(func() {
			for i := range each {
				r, err := j.Add(context.Background(), fmt.Appendf(nil, `{"w":%d,"i":%d}`, w, i))
				if err != nil || seen[r.Index].Swap(&r.Hash) != nil {
					t.Error("lost or repeated", r, err)
				}
				if i%9 == 0 && w == 0 {
					j.round(context.Background())
				}
			}
		})
	}
	group.Wait()
	j.round(t.Context())
	r := testkit.Must(Check(dir, []byte(j.signed.Note)))
	if r.Intact != writers*each || j.quorum.Load() != writers*each {
		t.Fatal(r)
	}
}

// A full disk refuses records, and the journal continues when there is space.
func TestDiskErrors(t *testing.T) {
	dir, _, _ := created(t, "atlas")
	j := opened(t, dir)
	defer j.Close()
	add(t, j, `{"n":0}`)
	path := today(j)
	good := j.records.file
	j.records.file = testkit.Must(os.Open(path)) // Read only.
	if _, err := j.Add(t.Context(), []byte(`{"n":"lost"}`)); err == nil {
		t.Fatal("stored on a disk that fails")
	}
	if testkit.Get(j.Handler(), "/readyz").Code != 503 || testkit.Get(j.Handler(), "/livez").Code != 204 {
		t.Fatal("the fault does not show")
	}
	j.records.file.Close()
	j.records.file = good
	// The failed write left more bytes than the next one has.
	if _, err := good.WriteAt([]byte(strings.Repeat("x", 5000)), j.records.end); err != nil {
		t.Fatal(err)
	}
	if r := add(t, j, `{"n":1}`); r.Index != 1 || testkit.Get(j.Handler(), "/readyz").Code != 204 {
		t.Fatal(r)
	}
	j.round(t.Context())
	if r := testkit.Must(Check(dir, nil)); r.Intact != 2 || len(r.Damaged) != 0 {
		t.Fatal(r)
	}
}

// Removing old days keeps every other proof.
func TestForget(t *testing.T) {
	dir, trust, _ := created(t, "atlas")
	j := opened(t, dir)
	// The clock of the journal cannot be changed, so earlier days are written
	// as it would have done.
	for i, day := range []string{"2026-01-01", "2026-01-02"} {
		a := &addition{fmt.Appendf(nil, `{"day":%q}`, day), make(chan result, 1)}
		j.store([]*addition{a})
		if r := <-a.result; r.err != nil || r.Index != uint64(i) {
			t.Fatal(r)
		}
		if err := os.Rename(today(j), filepath.Join(j.records.dir, day)); err != nil {
			t.Fatal(err)
		}
		j.records.close()
		j.records = days{dir: j.records.dir}
	}
	add(t, j, `{"day":"today"}`)
	j.round(t.Context())
	kept := testkit.Must(Prove(dir, 0)) // Given before its day is removed.
	if _, err := Forget(dir, "yesterday"); err == nil {
		t.Fatal("accepted a wrong date")
	}
	if n, err := Forget(dir, "2026-01-02"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	add(t, j, `{"day":"today"}`)
	j.round(t.Context())
	if _, err := Prove(dir, 0); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Fatal(err)
	}
	for _, p := range []Proof{kept, testkit.Must(Prove(dir, 1)), testkit.Must(Prove(dir, 3))} {
		if _, err := p.Verify(trust, time.Now()); err != nil {
			t.Fatal(p.Index, err)
		}
	}
	if r := testkit.Must(Check(dir, nil)); r.Signed != 4 || r.Intact != 3 || len(r.Damaged) != 0 {
		t.Fatal(r)
	}
	// The current day is never removed.
	if n, err := Forget(dir, "2999-01-01"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	j.Close()
	j = opened(t, dir)
	defer j.Close()
	if r := add(t, j, `{}`); r.Index != 4 {
		t.Fatal(r)
	}
}

// Somebody removed the file of today by hand.
func TestLostDay(t *testing.T) {
	dir, _, _ := created(t, "atlas")
	j := opened(t, dir)
	add(t, j, `{"n":0}`)
	j.round(t.Context())
	path := today(j)
	j.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		j = opened(t, dir)
		if r := add(t, j, `{"n":1}`); r.Index != uint64(i+1) {
			t.Fatal(r)
		}
		if i == 1 {
			j.round(t.Context())
		}
		j.Close()
	}
	if r := testkit.Must(Check(dir, nil)); r.Signed != 3 || r.Intact != 2 {
		t.Fatal(r)
	}
}

func TestStrict(t *testing.T) {
	for _, good := range []string{`{}`, ` {"a":[1,{"b":null}],"A":1} `, `{"a":{"x":1},"b":{"x":1}}`, `{"a":1,"b":1}`} {
		if err := Strict([]byte(good)); err != nil {
			t.Error(good, err)
		}
	}
	for _, bad := range []string{
		``, `[]`, `1`, `null`, `{} {}`, `{"a":1,}`, `{"a":1,"a":2}`, `{"a":1,"a":2}`, `{"x":[{"a":1,"a":2}]}`, `{"a":"` + "\xff" + `"}`,
		`{"a":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`, `{"a"}`, `{a:1}`, "{\"a\":\"\n\"}", `{"a":1`,
	} {
		if Strict([]byte(bad)) == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestOmittedValues(t *testing.T) {
	got, err := prepare([]byte(`{"Password":"x","apiKey":["x"],"max_tokens":5,"a":[{"client-secret":{"b":"x"},"token":null}],"n":12345678901234567890}`), omission(commonSecrets))
	if err != nil || string(got) != `{"Password":"[omitted]","a":[{"client-secret":"[omitted]","token":null}],"apiKey":"[omitted]","max_tokens":5,"n":12345678901234567890}` {
		t.Fatal(string(got), err)
	}
	if _, err := prepare([]byte(`{"a":"`+strings.Repeat("x", MaxEvent)+`"}`), nil); err == nil {
		t.Fatal("an event without limit")
	}
}

func TestSettings(t *testing.T) {
	dir, _, _ := created(t)
	path := filepath.Join(dir, settingsFile)
	good := string(testkit.Must(os.ReadFile(path)))
	for name, bad := range map[string]string{
		"stage": strings.Replace(good, "staging", "production ", 1), "log": strings.Replace(good, staging.Log, "https://x", 1),
		"interval": strings.Replace(good, "60", "0", 1), "field": strings.Replace(good, "Interval", "Intervals", 1), "empty": "",
	} {
		put(t, path, []byte(bad))
		if j, err := Open(dir); err == nil {
			j.Close()
			t.Error("accepted another", name)
		}
	}
	if _, err := Create(dir, staging); err == nil {
		t.Fatal("wrote over another journal")
	}
	for _, name := range []string{"", keyFile, tokenFile, settingsFile, recordsDir} {
		if info := testkit.Must(os.Stat(filepath.Join(dir, name))); info.Mode().Perm()&0077 != 0 {
			t.Error("others can read", name, info.Mode())
		}
	}
}

func TestHandler(t *testing.T) {
	dir, _, _ := created(t)
	j := opened(t, dir)
	server := httptest.NewServer(j.Handler())
	defer server.Close()
	send := func(token, kind, body string) int {
		t.Helper()
		req := testkit.Must(http.NewRequest(http.MethodPost, server.URL+"/records", strings.NewReader(body)))
		req.Header.Set("Content-Type", kind)
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		reply := testkit.Must(http.DefaultClient.Do(req))
		reply.Body.Close()
		return reply.StatusCode
	}
	valid := "Bearer " + j.token
	for name, c := range map[string]struct {
		token, kind, body string
		want              int
	}{
		"good":             {valid, "application/json; charset=utf-8", `{"a":1}`, 201},
		"no token":         {"", "application/json", `{"a":1}`, 401},
		"wrong token":      {valid + "x", "application/json", `{"a":1}`, 401},
		"form of a page":   {valid, "text/plain", `{"a":1}`, 415},
		"not an object":    {valid, "application/json", `[]`, 400},
		"repeated name":    {valid, "application/json", `{"a":1,"a":2}`, 400},
		"more than a line": {valid, "application/json", "{\"a\":1}\n{\"index\":0}", 400},
		"too long":         {valid, "application/json", `{"a":"` + strings.Repeat("x", MaxEvent) + `"}`, 413},
	} {
		if got := send(c.token, c.kind, c.body); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	for _, path := range []string{"/records", "/records/0", "/", "/key"} {
		if code := testkit.Get(j.Handler(), path).Code; code != 404 && code != 405 {
			t.Error("records can be read in", path, code)
		}
	}

	address := strings.TrimPrefix(server.URL, "http://")
	c := testkit.Must(Connect(address, filepath.Join(dir, tokenFile)))
	if r, err := c.Add(t.Context(), []byte(`{"b":1}`)); err != nil || r.Index != 1 || r.Hash == "" {
		t.Fatal(r, err)
	}
	if _, err := c.Add(t.Context(), []byte(`[]`)); err == nil {
		t.Fatal("the client hides a refusal")
	}
	for _, remote := range []string{"192.0.2.1:8090", "localhost:8090", "0.0.0.0:8090", "127.0.0.1"} {
		if _, err := Connect(remote, filepath.Join(dir, tokenFile)); err == nil {
			t.Error("sends records to", remote)
		}
	}
	j.Close()
	if _, err := c.Add(t.Context(), []byte(`{}`)); err == nil {
		t.Fatal("stored in a closed journal")
	}
	if _, err := j.Add(t.Context(), []byte(`{}`)); !errors.Is(err, errClosed) {
		t.Fatal(err)
	}
}

// The process signs what is left before it ends.
func TestRun(t *testing.T) {
	dir, _, _ := created(t, "atlas")
	j := opened(t, dir)
	defer j.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); j.Run(ctx) }()
	testkit.Eventually(t, "the first round", func() bool { return !j.Stalled() })
	add(t, j, `{}`)
	cancel()
	<-done
	if j.quorum.Load() != 1 {
		t.Fatal("records without a signature at the end")
	}
}
