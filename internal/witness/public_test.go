package witness

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

// What a listener open to the Internet answers.
func TestPublicHandler(t *testing.T) {
	log, root, _ := install(t)
	cfg := testkit.Config()
	path := public(log.Origin)
	for _, reads := range []bool{false, true} {
		cfg.Reads = reads
		w := testkit.Must(Open(Options{Config: cfg, Root: root}))
		h := w.Public()
		if !reads && testkit.Post(h, log.First()).Code != 200 {
			t.Fatal("submission")
		}
		want := map[string]int{"/readyz": 204, "/livez": 404, "/metrics": 404, "/": 404, "/add-checkpoint": 405, path: 404}
		if reads {
			want[path] = 200
		}
		for path, code := range want {
			if r := testkit.Get(h, path); r.Code != code {
				t.Errorf("%s with reads=%v returned %d, want %d", path, reads, r.Code, code)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPublicReadiness(t *testing.T) {
	w, _ := running(t)
	h := w.Public()
	ready := func() bool {
		r := testkit.Get(h, "/readyz")
		if r.Body.Len() != 0 || r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("X-Kuorun-Configuration") != "" {
			t.Fatal("more than an answer", r.Header(), r.Body)
		}
		return r.Code == 204
	}
	if !ready() {
		t.Fatal("not ready")
	}
	if err := Drain(w.main.root); err != nil {
		t.Fatal(err)
	}
	if testkit.Get(w, "/readyz").Code != 503 {
		t.Fatal("ready during maintenance")
	}
	testkit.Eventually(t, "maintenance", func() bool { return !ready() })
	if err := Resume(testkit.Config().Deployment, w.main.root); err != nil {
		t.Fatal(err)
	}
	testkit.Eventually(t, "service", ready)

	// Many probes in a second read the volumes once.
	if err := os.Remove(w.main.path(installation.Marker)); err != nil {
		t.Fatal(err)
	}
	start, probes := time.Now(), 0
	for ready() {
		probes++
	}
	if took := time.Since(start); probes < 10 || took > 5*readinessAge {
		t.Fatal("probes", probes, took)
	}
}

// The operator opens the main log of a witness that also has clients.
func TestOpenMainLog(t *testing.T) {
	log, root, _ := install(t)
	token := strings.Repeat("a", 64)
	cfg := testkit.Config()
	cfg.Clients = filepath.Join(t.TempDir(), "clients")
	write(t, cfg.Clients, fmt.Appendf(nil, `{"%x":60}`, sha256.Sum256([]byte(token))))
	send := func(w *Witness, authorization, body string) int {
		r, req := httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/add-checkpoint", strings.NewReader(body))
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		w.ServeHTTP(r, req)
		return r.Code
	}
	w := testkit.Must(Open(Options{Config: cfg, Root: root}))
	if code := send(w, "", log.First()); code != 401 {
		t.Fatal("closed main log", code)
	}
	w.Close()

	cfg.PublicMain, cfg.PublicRPM = true, "4"
	w = testkit.Must(Open(Options{Config: cfg, Root: root}))
	defer w.Close()
	if code := send(w, "", testkit.NewLog(log.Origin).First()); code != 403 {
		t.Fatal("forged submission", code)
	}
	if code := send(w, "", testkit.NewLog("example.org/other").First()); code != 404 {
		t.Fatal("another log", code)
	}
	if code := send(w, "", log.First()); code != 200 {
		t.Fatal("open main log", code)
	}
	if code := send(w, "Bearer "+strings.Repeat("b", 64), again(log, 0)); code != 401 {
		t.Fatal("unknown token", code)
	}
	// Whoever repeats its checkpoint leaves room for the log and its clients.
	last := 0
	for range 5 {
		last = send(w, "", again(log, 0))
	}
	if last != 429 {
		t.Fatal("without limit", last)
	}
	if code := send(w, "Bearer "+token, again(log, 0)); code != 200 {
		t.Fatal("client", code)
	}
	if code := send(w, "", grown(log, 1)); code != 200 {
		t.Fatal("new entries", code)
	}
}

// A list that has the main log opens it to its clients, like the other logs.
func TestMainLogOnAList(t *testing.T) {
	log, root, _ := install(t)
	token := strings.Repeat("a", 64)
	cfg := testkit.Config()
	cfg.Clients = filepath.Join(t.TempDir(), "clients")
	write(t, cfg.Clients, fmt.Appendf(nil, `{"%x":60}`, sha256.Sum256([]byte(token))))
	l := following(t, &listed{root: root, main: log, cfg: cfg})
	expect(t, l, log.First(), 404)

	pass := func(at time.Duration, logs ...*testkit.Log) {
		t.Helper()
		l.publish(t, logs...)
		if !l.refresh(context.Background()) {
			t.Fatal("list not read")
		}
		found := map[*store]bool{}
		for _, log := range logs {
			if s := l.find(log.Origin); s.key == log.Key {
				found[s] = true
			}
		}
		l.pauseUnlisted(found, time.Now().Add(at))
	}
	// A list cannot open it to another key.
	pass(0, testkit.NewLog(log.Origin))
	expect(t, l, log.First(), 404)

	pass(0, log)
	expect(t, l, log.First(), 200)
	expect(t, l, testkit.NewLog(log.Origin).First(), 403)
	metric(t, l, "kuorun_logs 1")

	// It has its own daily allowance, apart from the clients with a token.
	write(t, l.file, testkit.List(2, log))
	if !l.refresh(context.Background()) {
		t.Fatal("list not read")
	}
	expect(t, l, again(log, 0), 200)
	expect(t, l, again(log, 0), 200)
	expect(t, l, again(log, 0), 429)
	r, req := httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/add-checkpoint", strings.NewReader(again(log, 0)))
	req.Header.Set("Authorization", "Bearer "+token)
	l.ServeHTTP(r, req)
	if r.Code != 200 {
		t.Fatal("client", r.Code)
	}

	// It stays open after a restart, before any list can be read.
	l.Close()
	if err := os.Remove(l.file); err != nil {
		t.Fatal(err)
	}
	l.Witness = testkit.Must(Open(Options{Config: l.cfg, Root: root}))
	t.Cleanup(func() { l.Close() })
	expect(t, l, again(log, 0), 200)
	if l.refresh(context.Background()) {
		t.Fatal("missing list read")
	}
	expect(t, l, again(log, 0), 200)

	// A day out of the lists closes it again.
	pass(0)
	pass(23 * time.Hour)
	expect(t, l, grown(log, 1), 200)
	pass(25 * time.Hour)
	expect(t, l, again(log, 1), 404)
	l.restart(t)
	expect(t, l, again(log, 1), 404)
}

// Without client tokens, an open main log is bounded in the same way.
func TestOpenMainLogAlone(t *testing.T) {
	log, root, _ := install(t)
	cfg := testkit.Config()
	cfg.PublicMain, cfg.PublicRPM = true, "4"
	w := testkit.Must(Open(Options{Config: cfg, Root: root}))
	defer w.Close()
	for _, step := range []struct {
		body string
		want int
	}{{log.First(), 200}, {grown(log, 1), 200}, {log.First(), 409}} {
		if code := testkit.Post(w, step.body).Code; code != step.want {
			t.Fatal("got", code, "want", step.want)
		}
	}
	if !strings.Contains(testkit.Get(w, "/metrics").Body.String(), "kuorun_public_used_rpm 2\n") {
		t.Fatal("not counted")
	}
}
