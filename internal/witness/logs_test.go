package witness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	cos "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

// listed is a witness that reads its logs from a file.
type listed struct {
	*Witness
	cfg  config.Config
	root string
	main *testkit.Log
	file string
	kms  *testkit.KMS // Nil with local keys.
}

func withList(t *testing.T, logs ...*testkit.Log) *listed {
	t.Helper()
	main, root, _ := install(t)
	return following(t, &listed{root: root, main: main}, logs...)
}

// withRemoteKeys signs with a local replacement of AWS KMS.
func withRemoteKeys(t *testing.T, logs ...*testkit.Log) *listed {
	t.Helper()
	l := &listed{root: t.TempDir(), main: testkit.NewLog(config.SampleLog), kms: testkit.NewKMS(t)}
	testkit.Must(custody.CreateKMS(testkit.Config().Deployment, l.root, "atlas", l.main.Key, l.kms.Pins, l.kms.Client))
	return following(t, l, logs...)
}

func following(t *testing.T, l *listed, logs ...*testkit.Log) *listed {
	t.Helper()
	if l.cfg == (config.Config{}) {
		l.cfg = testkit.Config()
	}
	l.cfg.LogLists, l.cfg.Reads = filepath.Join(t.TempDir(), "logs"), true
	l.file = l.cfg.LogLists
	l.publish(t, logs...)
	l.start(t)
	return l
}

func (l *listed) publish(t *testing.T, logs ...*testkit.Log) {
	t.Helper()
	write(t, l.file, testkit.List(100, logs...))
}

func (l *listed) start(t *testing.T) {
	t.Helper()
	o := Options{Config: l.cfg, Root: l.root}
	if l.kms != nil {
		o.KMS = l.kms.Client
	}
	w, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	l.Witness = w
	if !w.refresh(context.Background()) {
		t.Fatal("list not read")
	}
}

func (l *listed) restart(t *testing.T) {
	t.Helper()
	l.Close()
	l.start(t)
}

func expect(t *testing.T, h http.Handler, body string, want int) string {
	t.Helper()
	r := testkit.Post(h, body)
	if r.Code != want {
		t.Fatalf("got %d, want %d", r.Code, want)
	}
	return r.Body.String()
}

func metric(t *testing.T, h http.Handler, line string) {
	t.Helper()
	if metrics := testkit.Get(h, "/metrics").Body.String(); !strings.Contains(metrics, line+"\n") {
		t.Fatalf("missing %q in\n%s", line, metrics)
	}
}

func public(log string) string { return fmt.Sprintf("/%x/checkpoint", sha256.Sum256([]byte(log))) }

func TestFollowedLogs(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	for _, log := range []*testkit.Log{l.main, one, two} {
		expect(t, l, log.First(), 200)
	}
	expect(t, l, testkit.NewLog("example.org/unknown").First(), 404)
	expect(t, l, testkit.NewLog("example.org/one").First(), 403)
	metric(t, l, "kuorun_logs 3")

	// Each log has its own history.
	expect(t, l, again(one, 0), 200)
	expect(t, l, again(two, 9), 422)
	expect(t, l, again(l.main, 9), 422)
	files := testkit.Must(filepath.Glob(filepath.Join(l.root, installation.Conflicts, "*.json")))
	if len(files) != 2 || ConflictFiles(l.root) != 2 {
		t.Fatal("evidence", files)
	}

	// The witness only adds. Another key or a missing entry changes nothing.
	three := testkit.NewLog("example.org/three")
	l.publish(t, testkit.NewLog("example.org/one"), three)
	if !l.refresh(context.Background()) {
		t.Fatal("list not read")
	}
	metric(t, l, "kuorun_logs 4")
	metric(t, l, "kuorun_log_list_ignored 1")
	expect(t, l, again(one, 0), 200)
	expect(t, l, again(two, 0), 200)
	expect(t, l, three.First(), 200)

	// Nor does a list that cannot be read.
	write(t, l.file, []byte("not a list"))
	if l.refresh(context.Background()) {
		t.Fatal("invalid list")
	}
	expect(t, l, again(two, 0), 200)

	l.publish(t)
	l.restart(t)
	metric(t, l, "kuorun_logs 4")
	for _, log := range []*testkit.Log{l.main, one, two, three} {
		expect(t, l, log.First(), 409)
		expect(t, l, again(log, 0), 200)
	}
}

// The names of the key and of the log can differ, and a log may sign with
// ML-DSA-44.
func TestKindsOfLogs(t *testing.T) {
	l := withList(t)
	other := testkit.NewLog("example.org/key")
	named := *other
	named.Origin = "Another name / 2026"
	private, key, err := cos.GenerateMLDSAKey("example.org/post-quantum")
	if err != nil {
		t.Fatal(err)
	}
	postQuantum := testkit.LogFrom(testkit.Must(cos.NewMLDSASigner(private)), key)
	impostor := testkit.NewLog("atlas")
	list := fmt.Sprintf("logs/v0\nvkey %s\norigin %s\nqpd 5\ncontact a\nvkey %s\nqpd 5\ncontact a\nvkey %s\nqpd 5\ncontact a\n", other.Key, named.Origin, key, impostor.Key)
	write(t, l.file, []byte(list))
	l.restart(t)
	metric(t, l, "kuorun_logs 3")
	metric(t, l, "kuorun_log_list_ignored 1") // A log with the name of the witness.
	for _, log := range []*testkit.Log{&named, postQuantum} {
		expect(t, l, log.First(), 200)
	}
	l.restart(t)
	metric(t, l, "kuorun_logs_closed 0")
	for _, log := range []*testkit.Log{&named, postQuantum} {
		expect(t, l, again(log, 0), 200)
	}
	expect(t, l, other.First(), 404)
}

// A volume that goes back in time closes the logs that it affects.
func TestRestoredLogStaysClosed(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	for _, log := range []*testkit.Log{l.main, one, two} {
		expect(t, l, log.First(), 200)
	}
	state := l.find(one.Origin).path(installation.State)
	old := testkit.Must(os.ReadFile(state))
	time.Sleep(1100 * time.Millisecond)
	expect(t, l, again(one, 0), 200)

	// While it runs, before the next signature.
	write(t, state, old)
	expect(t, l, again(one, 0), 503)
	metric(t, l, "kuorun_logs_closed 1")
	metric(t, l, "kuorun_ready 1")
	expect(t, l, again(two, 0), 200)
	// Anyone may still read what it signed last.
	if testkit.Get(l, public(one.Origin)).Code != 200 {
		t.Fatal("last signature hidden")
	}

	// And after a restart, where the list cannot bring it back.
	l.restart(t)
	metric(t, l, "kuorun_logs_closed 1")
	expect(t, l, one.First(), 503)
	expect(t, l, again(one, 0), 503)
	expect(t, l, again(two, 0), 200)
	if r := testkit.Get(l, public(one.Origin)); r.Code != 503 {
		t.Fatal("a closed log is not an unknown one", r.Code)
	}
	if !bytes.Equal(old, testkit.Must(os.ReadFile(state))) {
		t.Fatal("evidence modified")
	}

	// Without its marker or its entry it never starts again from zero.
	for _, name := range []string{installation.Marker, installation.Entry} {
		if err := os.Remove(l.find(two.Origin).path(name)); err != nil {
			t.Fatal(err)
		}
	}
	guard := filepath.Dir(l.find(one.Origin).path(installation.Marker))
	if err := os.RemoveAll(guard); err != nil {
		t.Fatal(err)
	}
	l.restart(t)
	expect(t, l, one.First(), 404)
	expect(t, l, two.First(), 404)
	metric(t, l, "kuorun_logs 1")
	metric(t, l, "kuorun_logs_closed 1")
	metric(t, l, "kuorun_log_list_ignored 2")
	expect(t, l, again(l.main, 0), 200)
}

// An interruption while a log is added leaves either no log or a complete one.
func TestInterruptedAddition(t *testing.T) {
	if root := os.Getenv("KUO_TEST_ADDITION"); root != "" {
		cfg := testkit.Config()
		cfg.LogLists = filepath.Join(root, "list")
		w := testkit.Must(Open(Options{Config: cfg, Root: root}))
		fmt.Println("open")
		w.refresh(context.Background())
		os.Exit(0)
	}
	kills := 6
	if soak() {
		kills = 100
	}
	partial := 0
	for i := range kills {
		main, root, _ := install(t)
		var logs []*testkit.Log
		list := "logs/v0\n"
		for j := range 40 {
			log := testkit.NewLog(fmt.Sprintf("example.org/%d", j))
			logs = append(logs, log)
			list += fmt.Sprintf("vkey %s\nqpd 100\ncontact test\n", log.Key)
		}
		write(t, filepath.Join(root, "list"), []byte(list))
		cmd := exec.Command(testkit.Must(os.Executable()), "-test.run=^TestInterruptedAddition$")
		cmd.Env = append(os.Environ(), "KUO_TEST_ADDITION="+root)
		output := testkit.Must(cmd.StdoutPipe())
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		output.Read(make([]byte, 4))
		time.Sleep(time.Duration(i%12) * 3 * time.Millisecond)
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()

		cfg := testkit.Config()
		cfg.LogLists = filepath.Join(root, "list")
		w := testkit.Must(Open(Options{Config: cfg, Root: root}))
		if n := w.count(); n > 1 && n < 41 {
			partial++
		}
		if w.unreadable != 0 || !w.refresh(context.Background()) || w.count() != 41 {
			t.Fatal("incomplete list after a restart", w.count())
		}
		for _, log := range append(logs, main) {
			expect(t, w, log.First(), 200)
		}
		w.Close()
	}
	if partial == 0 {
		t.Log("no interruption fell in the middle of the list")
	}
}

func TestStorageFaultOfFollowedLog(t *testing.T) {
	for _, point := range []string{"next", "latest", "head"} {
		t.Run(point, func(t *testing.T) {
			one := testkit.NewLog("example.org/one")
			l := withList(t, one)
			expect(t, l, l.main.First(), 200)
			expect(t, l, one.First(), 200)
			full := true
			l.persist = func(path string, data []byte) error {
				if full && strings.Contains(path, installation.Logs) && strings.HasSuffix(path, point) {
					return syscall.ENOSPC
				}
				return durable.Write(path, data)
			}
			expect(t, l, again(one, 0), 503)
			if testkit.Get(l, "/readyz").Code != 503 {
				t.Fatal("ready with a full volume")
			}
			for !l.updates.TryLock() {
				time.Sleep(time.Millisecond)
			}
			full = false
			l.updates.Unlock()
			testkit.Eventually(t, "recovery", func() bool { return testkit.Get(l, "/readyz").Code == 204 })
			expect(t, l, again(one, 0), 200)
			expect(t, l, again(l.main, 0), 200)
			metric(t, l, "kuorun_logs_closed 0")
			l.restart(t)
			expect(t, l, again(one, 0), 200)
		})
	}
}

func TestGuests(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	token := strings.Repeat("a", 64)
	l.cfg.Clients = filepath.Join(t.TempDir(), "clients")
	write(t, l.cfg.Clients, fmt.Appendf(nil, `{"%x":60}`, sha256.Sum256([]byte(token))))
	l.cfg.PublicRPM = "12"
	l.restart(t)

	// The clients of the main log need their token. The logs of a list do not.
	expect(t, l, l.main.First(), 404)
	expect(t, l, one.First(), 200)
	r := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/add-checkpoint", strings.NewReader(l.main.First()))
	req.Header.Set("Authorization", "Bearer "+token)
	if l.ServeHTTP(r, req); r.Code != 200 {
		t.Fatal(r.Code)
	}

	// Forged and invalid submissions use nothing.
	for range 30 {
		expect(t, l, testkit.NewLog("example.org/one").First(), 403)
		expect(t, l, one.First(), 409)
	}
	metric(t, l, "kuorun_public_used_rpm 1")
	metric(t, l, "kuorun_used_rpm 1")

	// Someone who repeats a public checkpoint cannot stop new ones.
	accepted := 0
	for range 30 {
		if r := testkit.Post(l, again(one, 0)); r.Code == 200 {
			accepted++
		} else if r.Code != 429 || r.Header().Get("Retry-After") == "" {
			t.Fatal("unexpected reply", r.Code)
		}
	}
	if accepted != 6 {
		t.Fatal("refreshes", accepted)
	}
	expect(t, l, two.First(), 200)
	h := rfc6962.DefaultHasher
	leaf := h.HashLeaf([]byte("next"))
	expect(t, l, testkit.Submission(1, [][]byte{leaf}, one.Checkpoint(2, h.HashChildren(make([]byte, 32), leaf))), 200)
}

func TestUnfollow(t *testing.T) {
	d := testkit.Config().Deployment
	one := testkit.NewLog("example.org/one")
	l := withList(t, one)
	expect(t, l, one.First(), 200)
	if Unfollow(d, l.root, "example.org/unknown") == nil || Unfollow(d, l.root, d.Log) == nil {
		t.Fatal("not a log from a list")
	}
	if err := Unfollow(d, l.root, one.Origin); err != nil {
		t.Fatal(err)
	}
	expect(t, l, again(one, 0), 404)
	l.restart(t)
	expect(t, l, one.First(), 404)
	if testkit.Get(l, public(one.Origin)).Code != 200 {
		t.Fatal("last signature hidden")
	}
	logs := testkit.Must(ExamineFollowed(d, l.root))
	if len(logs) != 1 || !logs[0].Ended || logs[0].Size != 1 || logs[0].Err != nil {
		t.Fatal(logs)
	}

	// The history continues where it was.
	if err := Follow(d, l.root, one.Origin); err != nil {
		t.Fatal(err)
	}
	if Follow(d, l.root, one.Origin) == nil || Follow(d, l.root, "example.org/unknown") == nil {
		t.Fatal("not a log that had ended")
	}
	expect(t, l, again(one, 0), 200)
	expect(t, l, again(one, 9), 422)
}

func TestAcceptClockOfFollowedLogs(t *testing.T) {
	d := testkit.Config().Deployment
	one := testkit.NewLog("example.org/one")
	l := withList(t, one)
	if AcceptClock(d, l.root) == nil {
		t.Fatal("nothing to accept")
	}
	expect(t, l, one.First(), 200)
	s := l.find(one.Origin)
	s.signedAt.Store(time.Now().Add(time.Hour).Unix())
	expect(t, l, again(one, 0), 503)
	if err := AcceptClock(d, l.root); err != nil {
		t.Fatal(err)
	}
	expect(t, l, again(one, 0), 200)
}

func TestPublicReads(t *testing.T) {
	one := testkit.NewLog("example.org/one")
	l := withList(t, one)
	get := func(path, etag string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		if l.ServeHTTP(r, req); r.Code != want {
			t.Fatalf("got %d, want %d", r.Code, want)
		}
		return r
	}
	path := public(one.Origin)
	get(path, "", 404)
	signatures := expect(t, l, one.First(), 200)
	r := get(path, "", 200)
	if r.Body.String() != one.Checkpoint(1, make([]byte, 32))+signatures {
		t.Fatal("not the cosigned checkpoint")
	}
	if !strings.HasPrefix(r.Header().Get("Cache-Control"), "public, max-age=") || r.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("caches cannot use it", r.Header())
	}
	etag := r.Header().Get("ETag")
	if get(path, etag, 304).Body.Len() != 0 {
		t.Fatal("unchanged checkpoint sent again")
	}
	time.Sleep(1100 * time.Millisecond)
	expect(t, l, again(one, 0), 200)
	last := get(path, etag, 200).Body.String()

	// Reading needs neither the disk nor the writer.
	l.updates.Lock()
	get(path, "", 200)
	l.updates.Unlock()
	if err := Drain(l.root); err != nil {
		t.Fatal(err)
	}
	get(path, "", 200)
	l.restart(t)
	if get(path, "", 200).Body.String() != last {
		t.Fatal("restart changed the checkpoint")
	}
	for _, unknown := range []string{public("example.org/two"), "/x/checkpoint", public(l.main.Origin)} {
		get(unknown, "", 404)
	}
	l.cfg.Reads = false
	l.restart(t)
	get(path, "", 404)
}

func TestFollowStops(t *testing.T) {
	l := withList(t)
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		fmt.Fprintln(w, "logs/v0")
	}))
	defer server.Close()
	l.Close()
	l.cfg.LogLists = server.URL
	w := testkit.Must(Open(Options{Config: l.cfg, Root: l.root}))
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Follow(ctx) }()
	testkit.Eventually(t, "first read", func() bool { return reads.Load() == 1 })
	if err := w.Reload(); err != nil {
		t.Fatal(err)
	}
	testkit.Eventually(t, "read on request", func() bool { return reads.Load() == 2 })
	cancel()
	<-done
}

// Many logs in one witness, with steady traffic from all of them. The long run
// has the size of the public staging lists. Set TMPDIR to a real disk, because
// a temporary directory in memory makes every durable write free.
// Every log has its own turn, so an operation that takes long only delays the
// submissions of its own log. A recovery waits for all of them.
func TestLogsDoNotWaitForEachOther(t *testing.T) {
	slow, other := testkit.NewLog("example.org/slow"), testkit.NewLog("example.org/other")
	l := withList(t, slow, other)
	expect(t, l, l.main.First(), 200)
	expect(t, l, other.First(), 200)
	entered, finish := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var full atomic.Bool
	l.persist = func(path string, data []byte) error {
		switch {
		case strings.Contains(path, hashOrigin(slow.Origin)):
			once.Do(func() { close(entered); <-finish })
		case full.Load() && strings.Contains(path, hashOrigin(other.Origin)):
			return syscall.ENOSPC
		}
		return durable.Write(path, data)
	}
	reply := make(chan int, 1)
	go func() { reply <- testkit.Post(l, slow.First()).Code }()
	<-entered
	expect(t, l, again(l.main, 0), 200)
	expect(t, l, again(other, 0), 200)
	metric(t, l, "kuorun_ready 1")

	full.Store(true)
	expect(t, l, again(other, 0), 503)
	full.Store(false)
	time.Sleep(firstRetry + 100*time.Millisecond)
	for range 3 {
		if testkit.Get(l, "/readyz").Code != 503 {
			t.Fatal("recovered during an update")
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(finish)
	// Nothing leaves while the witness is stopped. What it stored stays.
	if code := <-reply; code != 503 {
		t.Fatal("answered during a fault", code)
	}
	testkit.Eventually(t, "recovery", func() bool { return testkit.Get(l, "/readyz").Code == 204 })
	if code := testkit.Get(l.Public(), public(slow.Origin)).Code; code != 200 {
		t.Fatal("the update in progress was lost", code)
	}
	expect(t, l, again(slow, 0), 200)
	expect(t, l, again(other, 0), 200)
	metric(t, l, "kuorun_recoveries_total 1")
}

// The time that a remote key takes is not added up between logs.
func TestRemoteKeysSignInParallel(t *testing.T) {
	logs := make([]*testkit.Log, 12)
	for i := range logs {
		logs[i] = testkit.NewLog(fmt.Sprintf("example.org/%d", i))
	}
	l := withRemoteKeys(t, logs...)
	const delay = 100 * time.Millisecond
	l.kms.Delay.Store(int64(delay))
	start := time.Now()
	var wait sync.WaitGroup
	for _, log := range logs {
		wait.Go(func() {
			if code := testkit.Post(l, log.First()).Code; code != 200 {
				t.Error(log.Origin, code)
			}
		})
	}
	wait.Wait()
	if elapsed, serial := time.Since(start), 2*delay*time.Duration(len(logs)); elapsed > serial/2 {
		t.Fatalf("%d logs took %s", len(logs), elapsed)
	}
}

func TestManyLogs(t *testing.T) {
	count, seconds, rates := 100, 1, []int{100}
	if soak() {
		count, seconds, rates = 4000, 60, []int{10, 25, 50}
	}
	logs := make([]*testkit.Log, count)
	for i := range logs {
		logs[i] = testkit.NewLog(fmt.Sprintf("example.org/%d", i))
	}
	for name, l := range map[string]*listed{"local keys": withList(t), "remote keys": withRemoteKeys(t)} {
		t.Run(name, func(t *testing.T) { submitMany(t, l, logs, seconds, rates) })
	}
}

// submitMany measures how long the client waits at each rate.
func submitMany(t *testing.T, l *listed, logs []*testkit.Log, seconds int, rates []int) {
	l.cfg.PublicRPM, l.cfg.Inflight = "100000", "64"
	l.publish(t, logs...)
	start := time.Now()
	l.restart(t)
	added := time.Since(start)
	start = time.Now()
	l.restart(t)
	t.Logf("%d logs added in %s and opened in %s", len(logs), added, time.Since(start))
	if l.kms != nil {
		l.kms.Delay.Store(int64(30 * time.Millisecond))
	}

	server := httptest.NewServer(l)
	defer server.Close()
	server.Client().Timeout = 5 * time.Second
	type growing struct {
		sync.Mutex
		tree *testonly.Tree
	}
	trees := make([]growing, len(logs))
	for i := range trees {
		trees[i].tree = testonly.New(rfc6962.DefaultHasher)
	}
	signed := 0
	for _, rate := range rates {
		durations := make([]time.Duration, rate*seconds)
		var wait sync.WaitGroup
		start = time.Now()
		for i := range durations {
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(rate))))
			wait.Go(func() {
				g, log := &trees[i%len(logs)], logs[i%len(logs)]
				g.Lock()
				defer g.Unlock()
				from := g.tree.Size()
				g.tree.AppendData([]byte(fmt.Sprint(rate, i)))
				body := grow(g.tree, from, log.Checkpoint(g.tree.Size(), g.tree.Hash()))
				begin := time.Now()
				code, _, err := submit(server, body)
				durations[i] = time.Since(begin)
				if err != nil || code != http.StatusOK {
					t.Errorf("submission %d: %d %v", i, code, err)
				}
			})
		}
		wait.Wait()
		elapsed, n := time.Since(start), len(durations)
		signed += n
		slices.Sort(durations)
		t.Logf("%d submissions in %s, p50 %s, p99 %s, maximum %s", n, elapsed, durations[n/2], durations[n*99/100], durations[n-1])
	}
	metric(t, l, fmt.Sprintf("kuorun_signing_seconds_count %d", signed))
	if l.kms != nil {
		l.kms.Delay.Store(0)
	}
	l.restart(t)
	metric(t, l, "kuorun_logs_closed 0")
}

func TestRefusedList(t *testing.T) {
	main, root, _ := install(t)
	_ = main
	cfg := testkit.Config()
	cfg.LogLists = "http://example.org/list"
	if _, err := Open(Options{Config: cfg, Root: root}); err == nil {
		t.Fatal("plain HTTP list")
	}
	cfg.LogLists = "/missing"
	w := testkit.Must(Open(Options{Config: cfg, Root: root}))
	defer w.Close()
	if w.refresh(context.Background()) {
		t.Fatal("missing file")
	}
	metric(t, w, "kuorun_log_list_read_seconds 0")
	if errors.Is(custody.ErrMismatch, errIntegrity) {
		t.Fatal("a wrong key must stop the whole witness")
	}
}

// A damaged file of one log does not stop the others, now or after a restart.
func TestUnreadableLog(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	for _, log := range []*testkit.Log{l.main, one, two} {
		expect(t, l, log.First(), 200)
	}
	file := l.find(one.Origin).path(installation.State)
	if err := os.Chmod(file, 0); err != nil {
		t.Fatal(err)
	}
	expect(t, l, again(one, 0), 503)
	testkit.Eventually(t, "the other logs", func() bool { return testkit.Get(l, "/readyz").Code == 204 })
	expect(t, l, again(two, 0), 200)
	expect(t, l, again(one, 0), 503)
	metric(t, l, "kuorun_logs_closed 1")
	l.restart(t)
	expect(t, l, again(two, 0), 200)
	expect(t, l, again(l.main, 0), 200)
	expect(t, l, again(one, 0), 503)
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	l.restart(t)
	expect(t, l, again(one, 0), 200)
	metric(t, l, "kuorun_logs_closed 0")
}

func TestLogsThatLeaveTheLists(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	expect(t, l, one.First(), 200)
	pass := func(at time.Duration, logs ...*testkit.Log) {
		t.Helper()
		l.publish(t, logs...)
		if !l.refresh(context.Background()) {
			t.Fatal("list not read")
		}
		found := map[*store]bool{}
		for _, log := range logs {
			found[l.find(log.Origin)] = true
		}
		l.pauseUnlisted(found, time.Now().Add(at))
	}
	pass(48*time.Hour, two)
	expect(t, l, again(one, 0), 200)

	l.cfg.ListedOnly = true
	l.restart(t)
	pass(23*time.Hour, two)
	expect(t, l, again(one, 0), 200)
	pass(25*time.Hour, two)
	expect(t, l, again(one, 0), 404)
	expect(t, l, l.main.First(), 200)
	expect(t, l, two.First(), 200)
	metric(t, l, "kuorun_logs_unlisted 1")
	// It continues from its own history.
	pass(0, one, two)
	expect(t, l, again(one, 9), 422)
	expect(t, l, again(one, 0), 200)
	metric(t, l, "kuorun_logs_unlisted 0")
}

func TestAllowanceFollowsTheList(t *testing.T) {
	one := testkit.NewLog("example.org/one")
	l := withList(t, one)
	expect(t, l, one.First(), 200)
	write(t, l.file, testkit.List(2, one))
	if !l.refresh(context.Background()) {
		t.Fatal("list not read")
	}
	expect(t, l, again(one, 0), 200)
	expect(t, l, again(one, 0), 200)
	expect(t, l, again(one, 0), 429)
}

// Without client tokens a credential does not lift the limits of a list.
func TestCredentialOfNobody(t *testing.T) {
	one := testkit.NewLog("example.org/one")
	l := withList(t)
	write(t, l.file, testkit.List(2, one))
	l.restart(t)
	accepted := 0
	for i := range 10 {
		body := again(one, 0)
		if i == 0 {
			body = one.First()
		}
		r := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/add-checkpoint", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer x")
		if l.ServeHTTP(r, req); r.Code == 200 {
			accepted++
		}
	}
	if accepted != 3 { // The first tree and two refreshes.
		t.Fatal("limits not applied", accepted)
	}
}
