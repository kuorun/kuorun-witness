package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/limits"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/transport"
	"kuo.run/witness/internal/witness"
)

func hash(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

func TestManagedGateway(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	testkit.Certificates(t, dir)
	token := strings.Repeat("c", 64)
	cfg := testkit.Config()
	cfg.Clients = filepath.Join(dir, "clients")
	log := testkit.NewLog(cfg.Log)
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "operator", log.Key)))

	file := limits.File{Stage: cfg.Stage, Node: "operator"}
	p := &file.Policy
	publicKey := func(key string) string {
		return base64.StdEncoding.EncodeToString(testkit.Must(installation.KeyBytes(key)))
	}
	p.Ed, p.PQ = publicKey(keys[0]), publicKey(keys[1])
	p.Origin, p.Revision = cfg.Log, "ffabbd21-f7aa-4ffa-9f4b-ee1f42136420"
	p.Slots, p.RPM, p.PerClient = 1, 10, 2
	file.Clients = append(file.Clients, limits.Client{ID: "a40a4664-689d-4526-b531-e73e2aca9240", Hash: hash(token), RPM: 2})
	publish := func() {
		t.Helper()
		var allocations []string
		for _, c := range file.Clients {
			allocations = append(allocations, fmt.Sprintf("%s:%d", c.ID, c.RPM))
		}
		p.Checksum = hash(strings.Join([]string{"kuorun-limits-v2", cfg.Stage, p.Revision, file.Node, cfg.Log, p.Ed, p.PQ, fmt.Sprint(p.Slots), "10", "2", strings.Join(allocations, ",")}, "|"))
		if err := durable.Write(cfg.Clients, testkit.Must(json.Marshal(file))); err != nil {
			t.Fatal(err)
		}
	}
	publish()

	private := cfg
	private.MTLS = filepath.Join(dir, "node")
	signer := testkit.Must(witness.Open(witness.Options{Config: private, Root: root}))
	defer signer.Close()
	var differentRevision atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			if r.Header.Get("Authorization") != "" {
				t.Error("probe forwarded a client credential")
			}
			if differentRevision.Load() {
				w.Header().Set("X-Kuorun-Configuration", strings.Repeat("0", 64))
				w.WriteHeader(204)
				return
			}
		}
		signer.ServeHTTP(w, r)
	}))
	server.TLS = signer.Link().ServerConfig()
	server.StartTLS()
	defer server.Close()
	edge := testkit.Must(Open(cfg, server.Listener.Addr().String(), filepath.Join(dir, "edge")))
	probe := func(path string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		edge.ServeHTTP(w, r)
		if w.Code != want || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s returned %d, want %d without a body or caching", path, w.Code, want)
		}
	}
	probe("/readyz", 204)
	differentRevision.Store(true)
	probe("/readyz", 503)
	differentRevision.Store(false)
	if err := witness.Drain(root); err != nil {
		t.Fatal(err)
	}
	probe("/livez", 204)
	probe("/readyz", 503)
	if err := witness.Resume(cfg.Deployment, root); err != nil {
		t.Fatal(err)
	}
	probe("/readyz", 204)

	checkpoint := log.Checkpoint(1, make([]byte, 32))
	host := file.Hostname()
	send := func(authorization string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/add-checkpoint", strings.NewReader(testkit.Submission(0, nil, checkpoint)))
		r.Host = host
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		edge.ServeHTTP(w, r)
		return w
	}
	host = "other.witness.kuo.run"
	if send("Bearer "+token).Code != 421 {
		t.Fatal("unexpected host was forwarded")
	}
	host = file.Hostname()
	if send("").Code != 401 {
		t.Fatal("missing credential")
	}
	reply := send("Bearer " + token)
	trust := policy.Policy{Log: log.Key, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"operator": keys}}
	if reply.Code != 200 || trust.Verify(cfg.Deployment, []byte(checkpoint+reply.Body.String())) != nil {
		t.Fatal("gateway signature", reply.Code)
	}

	// A new reservation reaches both processes without a restart. The gateway
	// withdraws its readiness only while the two configurations differ.
	other := strings.Repeat("d", 64)
	file.Clients = append(file.Clients, limits.Client{ID: "b40a4664-689d-4526-b531-e73e2aca9240", Hash: hash(other), RPM: 1})
	p.Slots, p.Revision = 2, "0fabbd21-f7aa-4ffa-9f4b-ee1f42136420"
	publish()
	if send("Bearer "+other).Code != 401 {
		t.Fatal("limits applied before the operator asked")
	}
	if err := signer.Reload(); err != nil {
		t.Fatal(err)
	}
	probe("/readyz", 503)
	if err := edge.Reload(); err != nil {
		t.Fatal(err)
	}
	probe("/readyz", 204)
	if code := send("Bearer " + other).Code; code != 409 {
		t.Fatal("new reservation", code)
	}

	// Certificates are renewed on both sides. Until the peer follows, the
	// connection is refused instead of falling back to the previous trust.
	testkit.Certificates(t, dir)
	if err := signer.Reload(); err != nil {
		t.Fatal(err)
	}
	server.CloseClientConnections()
	probe("/readyz", 503)
	if err := edge.Reload(); err != nil {
		t.Fatal(err)
	}
	probe("/readyz", 204)
	good := testkit.Must(os.ReadFile(cfg.Clients))
	file.Node = "someone-else"
	publish()
	if signer.Reload() == nil || edge.Reload() == nil {
		t.Fatal("limits of another witness applied")
	}
	if err := durable.Write(cfg.Clients, good); err != nil {
		t.Fatal(err)
	}
	probe("/readyz", 204)
	server.Close()
	probe("/livez", 204)
	probe("/readyz", 503)
	if send("Bearer "+token).Code != 502 {
		t.Fatal("unavailable signer")
	}
	if send("Bearer "+token).Code != 429 {
		t.Fatal("client limit")
	}
}

// The gateway reports a slow signer and an oversized request as such.
func TestGatewayLimits(t *testing.T) {
	dir := t.TempDir()
	testkit.Certificates(t, dir)
	token := strings.Repeat("c", 64)
	cfg := testkit.Config()
	cfg.Clients = filepath.Join(dir, "clients")
	if err := os.WriteFile(cfg.Clients, fmt.Appendf(nil, `{"%s":10}`, hash(token)), 0600); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.WriteHeader(204)
			return
		}
		<-release
	}))
	server.TLS = testkit.Must(transport.Open(filepath.Join(dir, "node"))).ServerConfig()
	server.StartTLS()
	defer server.Close()
	defer close(release)
	edge := testkit.Must(Open(cfg, server.Listener.Addr().String(), filepath.Join(dir, "edge")))
	send := func(ctx context.Context, size int) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/add-checkpoint", strings.NewReader(strings.Repeat("a", size))).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		edge.ServeHTTP(w, r)
		return w
	}
	if code := send(context.Background(), 65<<10).Code; code != 413 {
		t.Fatal("oversized request", code)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if r := send(ctx, 10); r.Code != 504 || r.Header().Get("Retry-After") != "1" {
		t.Fatal("slow signer", r.Code)
	}
	if code := testkit.Get(edge, "/readyz").Code; code != 204 {
		t.Fatal("readiness waits for client traffic", code)
	}
	if !strings.Contains(testkit.Get(edge, "/metrics").Body.String(), "kuorun_requests_total{code=\"504\"} 1\n") {
		t.Fatal("status not counted")
	}
}

// Logs from a list need no reservation, and anyone can read their checkpoints.
func TestPublicLogs(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	testkit.Certificates(t, dir)
	cfg := testkit.Config()
	cfg.LogLists, cfg.Reads, cfg.PublicRPM = filepath.Join(dir, "logs"), true, "3"
	listed := testkit.NewLog("example.org/listed")
	if err := os.WriteFile(cfg.LogLists, testkit.List(100, listed), 0600); err != nil {
		t.Fatal(err)
	}
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "operator", testkit.NewLog(cfg.Log).Key))
	private := cfg
	private.MTLS = filepath.Join(dir, "node")
	signer := testkit.Must(witness.Open(witness.Options{Config: private, Root: root}))
	defer signer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	followed := make(chan struct{})
	go func() { defer close(followed); signer.Follow(ctx) }()
	defer func() { cancel(); <-followed }()

	server := httptest.NewUnstartedServer(signer)
	server.TLS = signer.Link().ServerConfig()
	server.StartTLS()
	defer server.Close()
	addr := server.Listener.Addr().String()
	edge := testkit.Must(Open(cfg, addr, filepath.Join(dir, "edge")))

	path := "/" + hash(listed.Origin) + "/checkpoint"
	first := listed.First()
	testkit.Eventually(t, "the list", func() bool { return testkit.Post(edge, first).Code == 200 })
	reply := testkit.Get(edge, path)
	if reply.Code != 200 || !strings.HasPrefix(reply.Body.String(), listed.Origin+"\n1\n") {
		t.Fatal("public checkpoint", reply.Code, reply.Body)
	}
	etag := reply.Header().Get("ETag")
	if etag == "" || !strings.HasPrefix(reply.Header().Get("Cache-Control"), "public") || reply.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("headers for caches and browsers", reply.Header())
	}
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("If-None-Match", etag)
	again := httptest.NewRecorder()
	edge.ServeHTTP(again, r)
	if again.Code != 304 || again.Body.Len() != 0 {
		t.Fatal("unchanged checkpoint", again.Code)
	}
	for _, unknown := range []string{"/" + hash("example.org/other") + "/checkpoint", "/latest/checkpoint", "/..%2fmetrics/checkpoint"} {
		if code := testkit.Get(edge, unknown).Code; code != 404 {
			t.Error(unknown, code)
		}
	}
	for range maxReads {
		edge.reads <- struct{}{}
	}
	if busy := testkit.Get(edge, path); busy.Code != 503 || busy.Header().Get("Retry-After") != "1" {
		t.Fatal("too many readers", busy.Code)
	}
	for range maxReads {
		<-edge.reads
	}

	unlisted := testkit.Post(edge, testkit.NewLog("example.org/other").First())
	if unlisted.Code != 404 {
		t.Fatal("log outside the lists", unlisted.Code)
	}
	server.Close()
	if code := testkit.Get(edge, path).Code; code != 503 {
		t.Fatal("reads without a witness", code)
	}

	cfg.Reads = false
	if code := testkit.Get(testkit.Must(Open(cfg, addr, filepath.Join(dir, "edge"))), path).Code; code != 404 {
		t.Fatal("reads are off", code)
	}
	cfg.LogLists = ""
	if _, err := Open(cfg, addr, filepath.Join(dir, "edge")); err == nil {
		t.Fatal("a gateway for nobody")
	}
}

func TestTarget(t *testing.T) {
	dir := t.TempDir()
	testkit.Certificates(t, dir)
	for _, addr := range []string{"", "witness.example:8443", "8.8.8.8:8443", "10.0.0.1", "10.0.0.1:0", "[fe80::1%eth0]:8443"} {
		if _, err := Open(testkit.Config(), addr, filepath.Join(dir, "edge")); err == nil {
			t.Errorf("accepted the target %q", addr)
		}
	}
}

func TestRequireHost(t *testing.T) {
	const host = "w-43c91fbe65a37628ea455329ee653108.staging.witness.kuo.run"
	handler := requireHost(host, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for name, want := range map[string]int{
		host:                                     204,
		host + ":443":                            204,
		strings.Replace(host, ".staging", "", 1): 421,
		"other." + host:                          421,
		"unknown":                                421,
		host + ":444":                            421,
	} {
		r := httptest.NewRequest("POST", "/add-checkpoint", nil)
		r.Host = name
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(name, w.Code)
		}
	}
}
