package witness

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// install creates a witness with both key types for a new log.
func install(t *testing.T) (log *testkit.Log, root string, keys []string) {
	t.Helper()
	log, root = testkit.NewLog(config.SampleLog), t.TempDir()
	return log, root, testkit.Keys(t, testkit.Must(custody.CreateHybrid(testkit.Config().Deployment, root, "atlas", log.Key)))
}

func open(t *testing.T, root string) *Witness {
	t.Helper()
	w, err := Open(Options{Config: testkit.Config(), Root: root})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

// running returns a witness that has signed a tree with one entry.
func running(t *testing.T) (*Witness, *testkit.Log) {
	t.Helper()
	log, root, _ := install(t)
	w := open(t, root)
	if code := testkit.Post(w, log.First()).Code; code != http.StatusOK {
		t.Fatal("first checkpoint", code)
	}
	return w, log
}

// again resubmits the tree of a running witness, which refreshes the time of
// its cosignatures. Another root byte makes it a conflicting tree.
func again(log *testkit.Log, root byte) string {
	return testkit.Submission(1, nil, log.Checkpoint(1, bytes.Repeat([]byte{root}, 32)))
}

// grown adds an entry to the first tree of a log.
func grown(log *testkit.Log, entry byte) string {
	h := rfc6962.DefaultHasher
	leaf := h.HashLeaf([]byte{entry})
	return testkit.Submission(1, [][]byte{leaf}, log.Checkpoint(2, h.HashChildren(make([]byte, 32), leaf)))
}

func read(t *testing.T, w *Witness, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(w.main.path(name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := durable.Write(path, data); err != nil {
		t.Fatal(err)
	}
}

func hybridPolicy(log *testkit.Log, keys []string) policy.Policy {
	return policy.Policy{Log: log.Key, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}}
}

func TestHybridProfile(t *testing.T) {
	d := testkit.Config().Deployment
	log, root, keys := install(t)
	w := open(t, root)
	checkpoint := log.Checkpoint(1, make([]byte, 32))
	r := testkit.Post(w, testkit.Submission(0, nil, checkpoint))
	if r.Code != http.StatusOK {
		t.Fatal(r.Code)
	}
	signatures := strings.SplitAfter(r.Body.String(), "\n")
	p := hybridPolicy(log, keys)
	if p.Verify(d, []byte(checkpoint+r.Body.String())) != nil ||
		p.Verify(d, []byte(checkpoint+signatures[0])) == nil || p.Verify(d, []byte(checkpoint+signatures[1])) == nil {
		t.Fatal("hybrid threshold")
	}
	p.QuorumPostQuantum, p.QuorumBoth = 0, 0
	if p.Verify(d, []byte(checkpoint+r.Body.String()+signatures[0])) == nil {
		t.Fatal("duplicate signature")
	}
	bad := []byte(checkpoint + r.Body.String())
	bad[len(bad)-16] ^= 1
	if p.Verify(d, bad) == nil {
		t.Fatal("accepted invalid pinned signature")
	}
	w.Close()
	for _, name := range []string{installation.PrivateMLDSA, installation.PublicMLDSA} {
		if err := os.Remove(w.main.path(name)); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(Options{Config: testkit.Config(), Root: root}); err == nil {
			t.Fatal("profile downgrade")
		}
	}
}

func TestIndependentDeployment(t *testing.T) {
	staging := testkit.Must(config.NewDeployment(config.Staging, "releases.example.org/v1"))
	production := testkit.Must(config.NewDeployment(config.Production, "releases.example.org/v1"))
	create := func(d config.Deployment) string {
		root := t.TempDir()
		testkit.Must(custody.CreateHybrid(d, root, "school", testkit.NewLog(d.Log).Key))
		if err := Match(d, root); err != nil {
			t.Fatal(err)
		}
		return root
	}
	try := func(d config.Deployment, root string) error {
		w, err := Open(Options{Config: config.Config{Deployment: d}, Root: root})
		if err == nil {
			w.Close()
		}
		return err
	}
	root := create(staging)
	if try(production, root) == nil || Match(production, root) == nil {
		t.Fatal("staging installation in production")
	}
	root = create(production)
	if err := try(production, root); err != nil {
		t.Fatal(err)
	}
	if try(staging, root) == nil || Match(staging, root) == nil {
		t.Fatal("production installation in staging")
	}
}

func TestOperationalReadiness(t *testing.T) {
	d := testkit.Config().Deployment
	log, root := testkit.NewLog(d.Log), t.TempDir()
	testkit.Must(custody.Create(d, root, "near", log.Key))
	w := open(t, root)
	call := func(method, path string, want int) string {
		t.Helper()
		r := httptest.NewRecorder()
		w.ServeHTTP(r, httptest.NewRequest(method, path, nil))
		if r.Code != want {
			t.Fatalf("%s returned %d, want %d", path, r.Code, want)
		}
		return r.Body.String()
	}
	call("GET", "/readyz", 204)
	if err := Drain(root); err != nil {
		t.Fatal(err)
	}
	call("GET", "/livez", 204)
	call("GET", "/readyz", 503)
	if call("POST", "/add-checkpoint", 503) != "" {
		t.Fatal("unexpected response")
	}
	if !strings.Contains(call("GET", "/metrics", 200), "kuorun_used_rpm 0\n") {
		t.Fatal("maintenance spent quota")
	}
	w.Close()
	w = open(t, root)
	call("GET", "/readyz", 503)
	if err := Resume(d, root); err != nil {
		t.Fatal(err)
	}
	call("GET", "/readyz", 204)
	w.main.persist = func(string, []byte) error { return errors.New("disk full") }
	r := testkit.Post(w, log.First())
	if r.Code != 503 || r.Header().Get("Retry-After") != "1" || w.main.breaker.kind() != storageFault || strings.Contains(r.Body.String(), "—") {
		t.Fatal("write error")
	}
	call("GET", "/readyz", 503)
	call("POST", "/add-checkpoint", 503)
	if err := os.Remove(w.main.path(installation.Marker)); err != nil {
		t.Fatal(err)
	}
	if Resume(d, root) == nil {
		t.Fatal("resume permitted without guard")
	}
}

func TestMonitor(t *testing.T) {
	d := testkit.Config().Deployment
	for _, hybrid := range []bool{false, true} {
		t.Run(fmt.Sprint("hybrid=", hybrid), func(t *testing.T) {
			log, root := testkit.NewLog(d.Log), t.TempDir()
			p := policy.Policy{Log: log.Key, Threshold: 1}
			if hybrid {
				p = hybridPolicy(log, testkit.Keys(t, testkit.Must(custody.CreateHybrid(d, root, "atlas", log.Key))))
			} else {
				p.Organizations = map[string][]string{"atlas": {testkit.Must(custody.Create(d, root, "atlas", log.Key))}}
			}
			w := open(t, root)
			local := w.Monitor(true)
			path := fmt.Sprintf("/%x/checkpoint", sha256.Sum256([]byte(d.Log)))
			get := func(h http.Handler, path string, want int) []byte {
				t.Helper()
				r := testkit.Get(h, path)
				if r.Code != want || (want != 200 && strings.Contains(r.Body.String(), "—")) {
					t.Fatalf("got %d, want %d", r.Code, want)
				}
				if want == 200 && r.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("cacheable checkpoint")
				}
				return r.Body.Bytes()
			}
			get(local, path, 404)
			reply := testkit.Post(w, log.First())
			if reply.Code != 200 {
				t.Fatal(reply.Code)
			}
			get(w, path, 404)
			get(w.Monitor(false), path, 404)
			get(local, "/"+strings.Repeat("0", 64)+"/checkpoint", 404)
			checkpoint := get(local, path, 200)
			if p.Verify(d, checkpoint) != nil || !bytes.HasSuffix(checkpoint, reply.Body.Bytes()) {
				t.Fatal("checkpoint does not match cosignatures")
			}
			head := httptest.NewRecorder()
			local.ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
			if head.Code != 405 || head.Header().Get("Allow") != "GET" {
				t.Fatal("unexpected method", head.Code)
			}
			w.Close()
			w = open(t, root)
			local = w.Monitor(true)
			if !bytes.Equal(checkpoint, get(local, path, 200)) {
				t.Fatal("restart changed checkpoint")
			}
			if err := Drain(root); err != nil {
				t.Fatal(err)
			}
			get(local, "/readyz", 503)
			get(local, path, 200)
			if err := os.Remove(w.main.path(installation.Marker)); err != nil {
				t.Fatal(err)
			}
			get(local, path, 503)
		})
	}
}

func TestConcurrentSubmissions(t *testing.T) {
	log, root, _ := install(t)
	cfg := testkit.Config()
	cfg.Inflight, cfg.RPM = "4", "600"
	w := testkit.Must(Open(Options{Config: cfg, Root: root}))
	defer w.Close()
	if testkit.Post(w, log.First()).Code != 200 {
		t.Fatal("initial write")
	}
	checkpoint := log.Checkpoint(1, make([]byte, 32))
	const workers, requests = 12, 20
	start := make(chan struct{})
	results := make(chan int, workers*requests)
	begin := time.Now()
	for range workers {
		go func() {
			<-start
			for range requests {
				r := testkit.Post(w, testkit.Submission(1, nil, checkpoint))
				if r.Code == 200 {
					if _, err := w.main.verify([]byte(checkpoint + r.Body.String())); err != nil {
						t.Error("unverifiable response")
					}
				} else if r.Code != 503 || r.Header().Get("Retry-After") != "1" || r.Body.Len() != 0 {
					t.Errorf("unexpected response %d", r.Code)
				}
				results <- r.Code
			}
		}()
	}
	close(start)
	signed := 0
	for range workers * requests {
		if <-results == 200 {
			signed++
		}
	}
	if signed == 0 || w.main.health() != ready {
		t.Fatal("no progress under load")
	}
	t.Logf("%d replies verified, %d deferred, elapsed %s", signed, workers*requests-signed, time.Since(begin))
	metrics := testkit.Get(w, "/metrics").Body.String()
	for _, want := range []string{"kuorun_inflight 0\n", fmt.Sprintf("kuorun_busy_total %d\n", workers*requests-signed), fmt.Sprintf("kuorun_used_rpm %d\n", signed+1)} {
		if !strings.Contains(metrics, want) {
			t.Error("inconsistent counters", want)
		}
	}
}

// Five witnesses of one log, and what a client accepts from them. With
// KUO_VECTOR the result is written for other implementations to verify.
func TestQuorum(t *testing.T) {
	d := testkit.Config().Deployment
	log := testkit.NewLog(d.Log)
	h := rfc6962.DefaultHasher
	one, two := h.HashLeaf([]byte("one")), h.HashLeaf([]byte("two"))
	first, second := log.Checkpoint(1, one), log.Checkpoint(2, h.HashChildren(one, two))
	p := policy.Policy{Log: log.Key, Threshold: 5, Organizations: map[string][]string{}}
	combined := second
	for i := range 5 {
		name, root := fmt.Sprintf("sim-%d", i), t.TempDir()
		p.Organizations[name] = []string{testkit.Must(custody.Create(d, root, name, log.Key))}
		w := open(t, root)
		reject := func(body string) {
			t.Helper()
			if r := testkit.Post(w, body); r.Code < 400 || strings.Contains(r.Body.String(), "—") {
				t.Fatalf("expected rejection, got %d %q", r.Code, r.Body.String())
			}
		}
		accept := func(body string) {
			t.Helper()
			if r := testkit.Post(w, body); r.Code != 200 {
				t.Fatalf("%d: %s", r.Code, r.Body.String())
			}
		}
		reject(testkit.Submission(0, nil, strings.Replace(first, "\n1\n", "\n2\n", 1)))
		reject(testkit.Submission(1, nil, first))
		reject(testkit.Submission(0, [][]byte{two}, first))
		accept(testkit.Submission(0, nil, first))
		if _, err := Open(Options{Config: testkit.Config(), Root: root}); err == nil {
			t.Fatal("second writer")
		}
		old := read(t, w, installation.State)
		reject(testkit.Submission(1, nil, log.Checkpoint(1, two)))
		reject(testkit.Submission(1, [][]byte{one}, second))
		replies := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { replies <- testkit.Post(w, testkit.Submission(1, [][]byte{two}, second)) }()
		}
		winner, loser := <-replies, <-replies
		if winner.Code != 200 {
			winner, loser = loser, winner
		}
		if winner.Code != 200 || loser.Code != 409 {
			t.Fatalf("concurrent updates returned %d and %d", winner.Code, loser.Code)
		}
		combined += winner.Body.String()
		w.Close()
		w = open(t, root)
		accept(testkit.Submission(2, nil, second))
		reject(testkit.Submission(1, nil, first))
		w.main.persist = func(path string, data []byte) error {
			if strings.HasSuffix(path, "/head") {
				return errors.New("simulated guard write failure")
			}
			return durable.Write(path, data)
		}
		reject(testkit.Submission(2, nil, second))
		write(t, w.main.path(installation.State), old)
		reject(testkit.Submission(1, nil, first))
		w.Close()
		if _, err := Open(Options{Config: testkit.Config(), Root: root}); err == nil {
			t.Fatal("stale restore")
		}
		if err := os.Remove(w.main.path(installation.State)); err != nil {
			t.Fatal(err)
		}
		reject(testkit.Submission(0, nil, first))
	}
	verify := func(checkpoint string) error { return p.Verify(d, []byte(checkpoint)) }
	if err := verify(combined); err != nil {
		t.Fatalf("%v in %s", err, combined)
	}
	if p.VerifyAt(d, []byte(combined), time.Now().Add(25*time.Hour)) == nil || p.VerifyAt(d, []byte(combined), time.Now().Add(-time.Hour)) == nil {
		t.Fatal("freshness")
	}
	if path := os.Getenv("KUO_VECTOR"); path != "" {
		vector := testkit.Must(json.Marshal(map[string]any{"policy": p, "note": combined, "first": first, "proof": base64.StdEncoding.EncodeToString(two)}))
		if err := os.WriteFile(path, vector, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if verify(second) == nil {
		t.Fatal("missing votes")
	}
	p.Organizations["sim-0"] = append(p.Organizations["sim-0"], p.Organizations["sim-1"]...)
	delete(p.Organizations, "sim-1")
	if verify(combined) == nil {
		t.Fatal("double vote")
	}
	p.Threshold = 4
	if err := verify(combined); err != nil {
		t.Fatal("threshold", err)
	}
	// The network operator can be pinned, but never adds a vote.
	p.Organizations["enigm"] = p.Organizations["sim-2"]
	delete(p.Organizations, "sim-2")
	if verify(combined) == nil {
		t.Fatal("managed")
	}
	p.Threshold = 1
	if verify(strings.ReplaceAll(combined, d.Log, "production")) == nil {
		t.Fatal("environment")
	}
}
