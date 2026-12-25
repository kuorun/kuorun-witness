package heartbeat

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/submission"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

func write(t *testing.T, path string, value any) string {
	t.Helper()
	data, ok := value.(string)
	if !ok {
		data = string(testkit.Must(json.Marshal(value)))
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// opened returns a service with a disposable key that submits without delay.
func opened(t *testing.T, targets ...target) (s *Service, verifier string) {
	t.Helper()
	d, dir := testkit.Config().Deployment, t.TempDir()
	private, _, err := note.GenerateKey(nil, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	description := write(t, filepath.Join(dir, "log.json"), settings{Stage: d.Stage, Log: d.Log, Start: start.Format(time.RFC3339), KeyFile: write(t, filepath.Join(dir, "key"), private+"\n")})
	list := write(t, filepath.Join(dir, "witnesses.json"), append([]target{}, targets...))
	s = testkit.Must(Open(d, description, list, nil))
	s.spread = 0
	return s, testkit.Must(VerifierKey(d, description))
}

func metric(s *Service, name string) string {
	for line := range strings.Lines(testkit.Get(s, "/metrics").Body.String()) {
		if value, ok := strings.CutPrefix(line, "kuorun_heartbeat_"+name+" "); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func expect(t *testing.T, s *Service, name, want string) {
	t.Helper()
	if got := metric(s, name); got != want {
		t.Fatalf("%s is %q, want %q", name, got, want)
	}
}

// Whoever writes the list cannot reach the network of the service.
func TestOnlyPublicTargets(t *testing.T) {
	visited := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { visited = true }))
	defer server.Close()
	s, _ := opened(t, target{Name: "inside", URL: server.URL}, target{Name: "named", URL: strings.Replace(server.URL, "http://127.0.0.1", "https://localhost", 1)})
	s.OnlyPublic()
	s.beat(context.Background(), start.Add(time.Minute))
	expect(t, s, `failed_total{witness="inside"}`, "1")
	expect(t, s, `failed_total{witness="named"}`, "1")
	if visited {
		t.Fatal("connected to a local address")
	}
}

// A real witness follows the log, also after a restart of the service and with
// a second copy of it.
func TestWitnessFollowsHeartbeat(t *testing.T) {
	var last atomic.Pointer[string]
	var handler atomic.Pointer[witness.Witness]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/add-checkpoint" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		recorded := httptest.NewRecorder()
		handler.Load().ServeHTTP(recorded, r)
		if recorded.Code == 200 {
			_, checkpoint, _ := strings.Cut(string(body), "\n\n")
			checkpoint += recorded.Body.String()
			last.Store(&checkpoint)
		}
		w.WriteHeader(recorded.Code)
		w.Write(recorded.Body.Bytes())
	}))
	defer server.Close()
	s, verifier := opened(t, target{Name: "north-01", URL: server.URL})
	cfg, root := testkit.Config(), t.TempDir()
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", verifier)))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	defer w.Close()
	handler.Store(w)
	trust := policy.Policy{Stage: cfg.Stage, Log: verifier, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}}
	size := func() string {
		t.Helper()
		checkpoint := *last.Load()
		if err := trust.Verify(cfg.Deployment, []byte(checkpoint)); err != nil {
			t.Fatal(err)
		}
		return strings.Split(checkpoint, "\n")[1]
	}

	if testkit.Get(s, "/readyz").Code != 503 || testkit.Get(s, "/livez").Code != 204 {
		t.Fatal("ready before the first signature")
	}
	s.beat(t.Context(), start.Add(90*time.Minute))
	s.beat(t.Context(), start.Add(91*time.Minute))
	if size() != "92" || testkit.Get(s, "/readyz").Code != 204 {
		t.Fatal("not signed", size())
	}
	expect(t, s, `accepted_total{witness="north-01"}`, "2")

	// A restart knows nothing of the witness and learns its size from it.
	again := testkit.Must(Open(cfg.Deployment, filepath.Join(filepath.Dir(s.path), "log.json"), s.path, nil))
	again.spread = 0
	again.beat(t.Context(), start.Add(5000*time.Minute))
	if size() != "5001" {
		t.Fatal(size())
	}
	// The first copy continues at the same time, with the same tree.
	s.beat(t.Context(), start.Add(5000*time.Minute))
	s.beat(t.Context(), start.Add(5001*time.Minute))
	if size() != "5002" {
		t.Fatal(size())
	}
	expect(t, s, `failed_total{witness="north-01"}`, "0")

	// Neither the same minute nor an earlier one is submitted again.
	s.beat(t.Context(), start.Add(5001*time.Minute))
	s.beat(t.Context(), start.Add(4000*time.Minute))
	expect(t, s, `accepted_total{witness="north-01"}`, "4")
	expect(t, s, "size", "5002")
	// A copy with a late clock sees that the witness is ahead.
	late := testkit.Must(Open(cfg.Deployment, filepath.Join(filepath.Dir(s.path), "log.json"), s.path, nil))
	late.spread = 0
	late.beat(t.Context(), start.Add(4999*time.Minute))
	expect(t, late, `failed_total{witness="north-01"}`, "1")
	if size() != "5002" || witness.ConflictFiles(root) != 0 {
		t.Fatal("the log showed two histories")
	}
}

func TestBeforeTheStart(t *testing.T) {
	s, _ := opened(t, target{Name: "north-01", URL: "http://127.0.0.1:1"})
	s.beat(t.Context(), start.Add(-time.Second))
	expect(t, s, "size", "0")
	expect(t, s, `failed_total{witness="north-01"}`, "0")
}

// Replies that are not a cosignature, and a witness that does not answer.
func TestFailuresAreSeparate(t *testing.T) {
	reply := func(status int, body string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:1/add-checkpoint")
			w.WriteHeader(status)
			io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s
	}
	stop := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer slow.Close()
	defer close(stop)
	var targets []target
	for name, url := range map[string]string{
		"good": reply(200, "— atlas AAAA\n").URL, "slow": slow.URL, "page": reply(200, "<html>").URL,
		"moved": reply(307, "").URL, "other": reply(404, "").URL, "changing": reply(409, "3\n").URL,
		"ahead": reply(409, "9000\n").URL, "garbage": reply(409, "-1").URL,
	} {
		targets = append(targets, target{Name: name, URL: url})
	}
	s, _ := opened(t, targets...)
	s.client = submission.NewClient(300 * time.Millisecond)
	begin := time.Now()
	s.beat(t.Context(), start.Add(time.Hour))
	if time.Since(begin) > 5*time.Second {
		t.Fatal("one witness delayed the round")
	}
	for _, target := range targets {
		accepted, failed := "0", "1"
		if target.Name == "good" {
			accepted, failed = "1", "0"
		}
		expect(t, s, fmt.Sprintf("accepted_total{witness=%q}", target.Name), accepted)
		expect(t, s, fmt.Sprintf("failed_total{witness=%q}", target.Name), failed)
	}
	expect(t, s, "witnesses", "8")
}

// With its keys in the list, a witness has to sign with all of them. Without
// this check anyone could answer with a line of text and look available.
func TestKeysOfTheList(t *testing.T) {
	cfg := testkit.Config()
	var handler atomic.Pointer[http.Handler]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*handler.Load()).ServeHTTP(w, r) }))
	defer server.Close()
	s, verifier := opened(t)
	keys := func(name string) (http.Handler, []string) {
		root := t.TempDir()
		keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, name, verifier)))
		w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
		t.Cleanup(func() { w.Close() })
		return w, keys
	}
	real, pinned := keys("atlas")
	stranger, others := keys("atlas")
	var half http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded := httptest.NewRecorder()
		real.ServeHTTP(recorded, r)
		line, _, _ := strings.Cut(recorded.Body.String(), "\n")
		w.WriteHeader(recorded.Code)
		io.WriteString(w, line+"\n")
	})
	var text http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "— atlas AAAA\n") })

	write(t, s.path, []target{{Name: "atlas", URL: server.URL, Keys: pinned}})
	for minute, c := range []struct {
		name    string
		answers http.Handler
		signed  string
	}{{"itself", real, "1"}, {"a line of text", text, "1"}, {"another witness", stranger, "1"}, {"one of its keys", half, "1"}, {"itself again", real, "2"}} {
		handler.Store(&c.answers)
		s.beat(t.Context(), start.Add(time.Duration(minute+1)*time.Minute))
		if got := metric(s, `accepted_total{witness="atlas"}`); got != c.signed {
			t.Fatalf("%s: %s accepted, want %s", c.name, got, c.signed)
		}
	}
	expect(t, s, `failed_total{witness="atlas"}`, "3")
	if took := metric(s, `answer_seconds{witness="atlas"}`); took == "" || took == "0" {
		t.Fatal("no time for the answer", took)
	}
	for _, wrong := range [][]string{{"atlas"}, {pinned[0], others[0]}, append(slices.Clone(pinned), others[0]), {verifier}} {
		write(t, s.path, []target{{Name: "atlas", URL: server.URL, Keys: wrong}})
		if s.Reload() == nil {
			t.Error("accepted", wrong)
		}
	}
}

// Those that do not answer use up neither the time nor the places of the rest.
func TestManyFailures(t *testing.T) {
	stop := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer slow.Close()
	defer close(stop)
	var arrived atomic.Int64
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived.Store(time.Now().UnixNano())
		io.WriteString(w, "— atlas AAAA\n")
	}))
	defer good.Close()
	targets := []target{{Name: "good", URL: good.URL}}
	for i := range 2 * simultaneous {
		targets = append(targets, target{Name: fmt.Sprintf("slow-%d", i), URL: slow.URL})
	}
	s, _ := opened(t, targets...)
	const patience = 200 * time.Millisecond
	s.client = submission.NewClient(patience)
	s.beat(t.Context(), start.Add(time.Hour))
	begin := time.Now()
	s.beat(t.Context(), start.Add(time.Hour+time.Minute))
	if waited := time.Unix(0, arrived.Load()).Sub(begin); waited < 0 || waited > patience {
		t.Fatal("waited for the ones that fail", waited)
	}
	expect(t, s, `accepted_total{witness="good"}`, "2")
	expect(t, s, `failed_total{witness="slow-0"}`, "2")
}

func TestListOfWitnesses(t *testing.T) {
	s, _ := opened(t, target{Name: "north-01", URL: "http://127.0.0.1:1"})
	s.beat(t.Context(), start)
	good := testkit.Must(os.ReadFile(s.path))
	for _, bad := range []string{
		"", "null", "{}", `[{"name":"north-01","url":"http://example.org"}]`, `[{"name":"north-01","url":"http://localhost:1"}]`,
		`[{"name":"north-01","url":"https://example.org/?a=b"}]`, `[{"name":"north-01","url":"https://user@example.org"}]`,
		`[{"name":"North","url":"https://example.org"}]`, `[{"name":"a\"b","url":"https://example.org"}]`,
		`[{"name":"one","url":"https://example.org"},{"name":"one","url":"https://example.com"}]`,
		`[{"name":"one","url":"https://example.org","token":"x"}]`,
	} {
		write(t, s.path, bad)
		if s.Reload() == nil {
			t.Error("accepted", bad)
		}
	}
	if err := os.Remove(s.path); err != nil {
		t.Fatal(err)
	}
	s.beat(t.Context(), start.Add(time.Minute))
	expect(t, s, `failed_total{witness="north-01"}`, "2")

	write(t, s.path, string(good[:len(good)-1])+`,{"name":"south-01","url":"https://example.org/witness/"}]`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	expect(t, s, `failed_total{witness="north-01"}`, "2")
	expect(t, s, `failed_total{witness="south-01"}`, "0")
	if s.followers["south-01"].URL != "https://example.org/witness/add-checkpoint" {
		t.Fatal(s.followers["south-01"].URL)
	}
	if _, err := readTargets(config.Deployment{Stage: config.Production, Log: s.deployment.Log}, s.verifier, write(t, s.path, `[{"name":"one","url":"http://127.0.0.1:1"}]`)); err == nil {
		t.Fatal("plain HTTP in production")
	}
	write(t, s.path, "[]")
	if err := s.Reload(); err != nil || len(s.followers) != 0 {
		t.Fatal("an empty list is valid", err)
	}
}

func TestExternalKey(t *testing.T) {
	remote, d, dir := testkit.NewKMS(t), testkit.Config().Deployment, t.TempDir()
	var pins custody.Pins
	if err := json.Unmarshal(remote.Pins, &pins); err != nil {
		t.Fatal(err)
	}
	public := base64.StdEncoding.EncodeToString(remote.Ed)
	good := settings{Stage: d.Stage, Log: d.Log, Start: start.Format(time.RFC3339), KeyARN: pins.EdARN, Public: public}
	path, list := filepath.Join(dir, "log.json"), write(t, filepath.Join(dir, "witnesses.json"), "[]")
	s := testkit.Must(Open(d, write(t, path, good), list, remote.Client))
	verifier := testkit.Must(note.NewVerifier(testkit.Must(VerifierKey(d, path))))
	checkpoint := testkit.Must(s.checkpoint(t.Context(), 1))
	if _, err := note.Open([]byte(checkpoint), note.VerifierList(verifier)); err != nil {
		t.Fatal(err)
	}
	// A key that answers for another one never signs the log.
	other := good
	other.Public = base64.StdEncoding.EncodeToString(testkit.NewKMS(t).Ed)
	s = testkit.Must(Open(d, write(t, path, other), list, remote.Client))
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // Without waiting for another attempt.
	if _, err := s.checkpoint(ctx, 1); err == nil {
		t.Fatal("signature of another key")
	}

	for name, change := range map[string]func(*settings){
		"stage":     func(s *settings) { s.Stage = config.Production },
		"log":       func(s *settings) { s.Log = "other.example/log" },
		"start":     func(s *settings) { s.Start = "2027-01-01T00:00:30Z" },
		"no start":  func(s *settings) { s.Start = "" },
		"alias":     func(s *settings) { s.KeyARN = "alias/heartbeat" },
		"public":    func(s *settings) { s.Public = "" },
		"two keys":  func(s *settings) { s.KeyFile = path },
		"no key":    func(s *settings) { s.KeyARN, s.Public = "", "" },
		"lost file": func(s *settings) { s.KeyARN, s.Public, s.KeyFile = "", "", filepath.Join(dir, "missing") },
	} {
		bad := good
		change(&bad)
		if _, err := Open(d, write(t, path, bad), list, remote.Client); err == nil {
			t.Error("accepted another", name)
		}
	}
	production := config.Deployment{Stage: config.Production, Log: "heartbeat.example/log"}
	local := settings{Stage: production.Stage, Log: production.Log, Start: good.Start, KeyFile: path}
	if _, err := Open(production, write(t, path, local), list, nil); err == nil || !strings.Contains(err.Error(), "staging only") {
		t.Fatal("local key in production", err)
	}
}
