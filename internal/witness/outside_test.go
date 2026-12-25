package witness

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/counter"
	"kuo.run/witness/internal/testkit"
)

// restore puts both volumes back as they were.
func restore(t *testing.T, root string, saved map[string]string) {
	t.Helper()
	for _, volume := range []string{"state", "guard"} {
		err := filepath.WalkDir(filepath.Join(root, volume), func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			return os.Remove(path)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range saved {
		if err := os.MkdirAll(filepath.Dir(root+name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// counted opens a witness whose number is kept in a bucket.
func counted(t *testing.T, root string, remote *testkit.S3) (*Witness, error) {
	t.Helper()
	w, err := Open(Options{Config: testkit.Config(), Root: root, Outside: counter.Bucket(remote.Client, "example-bucket", "atlas")})
	if err == nil {
		t.Cleanup(func() { w.Close() })
	}
	return w, err
}

func advance(t *testing.T, w *Witness) {
	t.Helper()
	if err := w.outside.advance(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestVolumesRestoredTogether(t *testing.T) {
	log, root, _ := install(t)
	remote := testkit.NewS3()
	w := testkit.Must(counted(t, root, remote))
	submit := func(w *Witness, body string, want int) {
		t.Helper()
		if code := testkit.Post(w, body).Code; code != want {
			t.Fatal("got", code, "want", want)
		}
	}
	submit(w, log.First(), 200)
	advance(t, w)
	early := files(t, root)
	submit(w, grown(log, 1), 200)
	advance(t, w)
	w.Close()
	last := files(t, root)

	// Both volumes agree with each other, and only the number tells.
	restore(t, root, early)
	if err := Match(testkit.Config().Deployment, root); err != nil {
		t.Fatal(err)
	}
	if _, err := counted(t, root, remote); err == nil || !strings.Contains(err.Error(), "does not belong to these volumes") {
		t.Fatal(err)
	}
	if !maps.Equal(early, files(t, root)) {
		t.Fatal("changed the volumes")
	}

	// The last ones continue, and refuse another tree of the same size.
	restore(t, root, last)
	w = testkit.Must(counted(t, root, remote))
	submit(w, grown(log, 2), 409)
	w.Close()

	// A copy made before this start is an old one, although nothing was signed.
	restore(t, root, last)
	if _, err := counted(t, root, remote); err == nil {
		t.Fatal("accepted a copy from before the last start")
	}
}

// Two hosts with a copy of the same volumes: the first one stops.
func TestSecondCopyIsNoticed(t *testing.T) {
	interval := countEvery
	countEvery = 10 * time.Millisecond
	defer func() { countEvery = interval }()

	log, root, _ := install(t)
	remote := testkit.NewS3()
	w := testkit.Must(counted(t, root, remote))
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); w.Run(ctx) }()
	defer func() { stop(); <-ended }()
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	covered := func() bool { return w.outside.behind(time.Now()) == 0 }
	testkit.Eventually(t, "the number to cover the signature", covered)
	time.Sleep(5 * countEvery)

	other := t.TempDir()
	if err := os.CopyFS(other, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	copied := testkit.Must(counted(t, other, remote))
	if code := testkit.Post(copied, again(log, 0)).Code; code != 200 {
		t.Fatal("the last copy", code)
	}
	testkit.Post(w, again(log, 0))
	testkit.Eventually(t, "the first copy to stop", func() bool {
		return strings.Contains(testkit.Get(w, "/metrics").Body.String(), `kuorun_fault{kind="integrity"} 1`)
	})
	if code := testkit.Post(w, again(log, 0)).Code; code != 503 {
		t.Fatal("two copies sign", code)
	}
}

// A short failure of the place outside stops nobody, but no witness starts
// without it.
func TestPlaceOutsideDoesNotAnswer(t *testing.T) {
	log, root, _ := install(t)
	remote := testkit.NewS3()
	w := testkit.Must(counted(t, root, remote))
	remote.Down.Store(true)
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	if w.outside.advance(context.Background()) == nil {
		t.Fatal("advanced without an answer")
	}
	if w.outside.behind(time.Now()) == 0 {
		t.Fatal("covered without an answer")
	}
	w.outside.signed(time.Now().Add(-90 * time.Second))
	if metrics := testkit.Get(w, "/metrics").Body.String(); !strings.Contains(metrics, "kuorun_counter_behind_seconds 9") {
		t.Fatal(metrics)
	}
	if code := testkit.Post(w, grown(log, 1)).Code; code != 200 {
		t.Fatal("stopped with the place outside", code)
	}
	w.Close()
	if _, err := counted(t, root, remote); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatal(err)
	}
	remote.Down.Store(false)
	w = testkit.Must(counted(t, root, remote))
	if metrics := testkit.Get(w, "/metrics").Body.String(); !strings.Contains(metrics, "kuorun_counter_behind_seconds 0\n") {
		t.Fatal(metrics)
	}
	// Without cosignatures there is nothing to cover.
	writes := remote.Writes.Load()
	advance(t, w)
	if remote.Writes.Load() != writes {
		t.Fatal("wrote for nothing")
	}
}

// What a restore of both volumes can hide ends with countLimit, however long the
// place outside is away.
func TestLongOutageOfThePlaceOutside(t *testing.T) {
	log, root, _ := install(t)
	remote := testkit.NewS3()
	w := testkit.Must(counted(t, root, remote))
	remote.Down.Store(true)
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	if w.outside.advance(context.Background()) == nil {
		t.Fatal("advanced without an answer")
	}
	w.outside.signed(time.Now().Add(-countLimit + 10*time.Second))
	if code := testkit.Post(w, again(log, 0)).Code; code != 200 {
		t.Fatal("stopped before the limit", code)
	}
	w.outside.signed(time.Now().Add(-countLimit))
	before := files(t, root)
	if code := testkit.Get(w, "/readyz").Code; code != 503 {
		t.Fatal("ready before anyone submits", code)
	}
	for range 3 {
		if r := testkit.Post(w, grown(log, 1)); r.Code != 503 || r.Header().Get("Retry-After") == "" {
			t.Fatal("signed after the limit", r.Code)
		}
	}
	// The retries do not open it while the place is still away.
	ready := func() bool {
		w.breaker.mu.Lock()
		w.breaker.retry = time.Time{}
		w.breaker.mu.Unlock()
		return testkit.Get(w, "/readyz").Code == 204
	}
	for range 20 {
		if ready() {
			t.Fatal("ready without the place outside")
		}
		time.Sleep(time.Millisecond)
	}
	metrics := testkit.Get(w, "/metrics").Body.String()
	for _, line := range []string{`kuorun_fault{kind="counter"} 1`, `kuorun_faults_total{kind="counter"} 1`, "kuorun_recoveries_total 0"} {
		if !strings.Contains(metrics, line+"\n") {
			t.Fatal(line, metrics)
		}
	}
	if after := files(t, root); after["/state/latest"] != before["/state/latest"] || after["/guard/head"] != before["/guard/head"] {
		t.Fatal("stored a checkpoint after the limit")
	}

	// It continues where it was, without help and without a restart.
	remote.Down.Store(false)
	advance(t, w)
	testkit.Eventually(t, "signing again", ready)
	if code := testkit.Post(w, grown(log, 1)).Code; code != 200 {
		t.Fatal("did not continue", code)
	}
	if code := testkit.Post(w, grown(log, 2)).Code; code != 409 {
		t.Fatal("accepted a second history", code)
	}
}

// The keys can answer when the limit has passed.
func TestLimitPassesWhileSigning(t *testing.T) {
	log, root, _ := install(t)
	other := t.TempDir()
	if err := os.CopyFS(other, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	twin := open(t, other)
	if code := testkit.Post(twin, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	cosigned := read(t, twin, "state/latest")

	w := testkit.Must(counted(t, root, testkit.NewS3()))
	before := files(t, root)
	err := w.main.update(context.Background(), func([]byte) ([]byte, error) {
		w.outside.signed(time.Now().Add(-countLimit))
		return cosigned, nil
	})
	if err == nil || !maps.Equal(before, files(t, root)) {
		t.Fatal("stored a cosignature after the limit", err)
	}
}

// A number left halfway by an outage is also in the copies made meanwhile.
func TestCopyMadeDuringAnOutage(t *testing.T) {
	log, root, _ := install(t)
	remote := testkit.NewS3()
	w := testkit.Must(counted(t, root, remote))
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	remote.Down.Store(true)
	if w.outside.advance(context.Background()) == nil {
		t.Fatal("advanced without an answer")
	}
	early := files(t, root)
	if code := testkit.Post(w, grown(log, 1)).Code; code != 200 {
		t.Fatal(code)
	}
	remote.Down.Store(false)
	advance(t, w)
	if w.outside.behind(time.Now()) != 0 {
		t.Fatal("not covered")
	}
	w.Close()
	restore(t, root, early)
	if _, err := counted(t, root, remote); err == nil || !strings.Contains(err.Error(), "does not belong to these volumes") {
		t.Fatal("started without its last cosignature", err)
	}
}

// line is the way of one host to the place outside, which can be cut for that
// host alone.
type line struct {
	counter.Place
	cut atomic.Bool
}

var errCut = errors.New("no route to the place outside")

func (l *line) Read(ctx context.Context) (string, string, error) {
	if l.cut.Load() {
		return "", "", errCut
	}
	return l.Place.Read(ctx)
}

func (l *line) Write(ctx context.Context, value, version string) (string, error) {
	if l.cut.Load() {
		return "", errCut
	}
	return l.Place.Write(ctx, value, version)
}

// twins returns a host in service and a copy of its volumes on another host,
// each one with its own line.
func twins(t *testing.T) (log *testkit.Log, first *Witness, firstLine *line, open func() (*Witness, error)) {
	t.Helper()
	log, root, _ := install(t)
	remote := testkit.NewS3()
	host := func(root string, l *line) (*Witness, error) {
		w, err := Open(Options{Config: testkit.Config(), Root: root, Outside: l})
		if err == nil {
			t.Cleanup(func() { w.Close() })
		}
		return w, err
	}
	place := counter.Bucket(remote.Client, "example-bucket", "atlas")
	firstLine = &line{Place: place}
	first = testkit.Must(host(root, firstLine))
	if code := testkit.Post(first, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	advance(t, first)
	other := t.TempDir()
	if err := os.CopyFS(other, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	return log, first, firstLine, func() (*Witness, error) { return host(other, &line{Place: place}) }
}

// The copy takes over while the first host cannot reach the place outside, so
// nothing can tell it. It signs for countLimit at most, and never again.
func TestHandoverDuringAnOutage(t *testing.T) {
	log, first, firstLine, open := twins(t)
	firstLine.cut.Store(true)
	second := testkit.Must(open())
	if code := testkit.Post(second, again(log, 0)).Code; code != 200 {
		t.Fatal("the copy does not take over", code)
	}

	if code := testkit.Post(first, again(log, 0)).Code; code != 200 {
		t.Fatal(code)
	}
	if err := first.outside.advance(context.Background()); !errors.Is(err, errCut) {
		t.Fatal(err)
	}
	first.outside.signed(time.Now().Add(-countLimit))
	if code := testkit.Post(first, again(log, 0)).Code; code != 503 {
		t.Fatal("both sign after the limit", code)
	}

	// With the line back it learns that it was replaced, and stays stopped.
	firstLine.cut.Store(false)
	err := first.outside.advance(context.Background())
	if !errors.Is(err, errIntegrity) || !errors.Is(err, counter.ErrBehind) {
		t.Fatal(err)
	}
	first.breaker.trip(err)
	for range 3 {
		first.breaker.mu.Lock()
		first.breaker.retry = time.Time{}
		first.breaker.mu.Unlock()
		if code := testkit.Post(first, again(log, 0)).Code; code != 503 {
			t.Fatal("both sign", code)
		}
	}
	if code := testkit.Post(second, grown(log, 1)).Code; code != 200 {
		t.Fatal("the copy stopped too", code)
	}
}

// With both hosts connected the first one stops at its next advance.
func TestHandoverIsNoticedAtTheNextAdvance(t *testing.T) {
	log, first, _, open := twins(t)
	testkit.Must(open())
	if code := testkit.Post(first, again(log, 0)).Code; code != 200 {
		t.Fatal(code)
	}
	if err := first.outside.advance(context.Background()); !errors.Is(err, errIntegrity) {
		t.Fatal(err)
	}
}

// Several copies of the same volumes start at once, and one takes over.
func TestConcurrentHandover(t *testing.T) {
	for range 20 {
		_, root, _ := install(t)
		remote := testkit.NewS3()
		testkit.Must(counted(t, root, remote)).Close()
		copies := make([]string, 4)
		for i := range copies {
			copies[i] = t.TempDir()
			if err := os.CopyFS(copies[i], os.DirFS(root)); err != nil {
				t.Fatal(err)
			}
		}
		var started atomic.Int32
		var wait sync.WaitGroup
		for _, dir := range copies {
			wait.Go(func() {
				w, err := Open(Options{Config: testkit.Config(), Root: dir, Outside: counter.Bucket(remote.Client, "example-bucket", "atlas")})
				if err == nil {
					started.Add(1)
					w.Close()
				} else if !strings.Contains(err.Error(), "does not belong to these volumes") {
					t.Error(err)
				}
			})
		}
		wait.Wait()
		if n := started.Load(); n != 1 {
			t.Fatal("copies in service:", n)
		}
	}
}

func TestCounterSettings(t *testing.T) {
	cfg, elsewhere := testkit.Config(), t.TempDir()
	_, root, _ := install(t)
	try := func(address string) error {
		cfg.Counter = address
		w, err := Open(Options{Config: cfg, Root: root})
		if err == nil {
			defer w.Close()
			if RenewCounter(cfg, root, nil) == nil {
				t.Fatal("renewed while the witness runs")
			}
		}
		return err
	}
	if err := try(""); err != nil {
		t.Fatal(err)
	}
	if err := try(elsewhere); err != nil {
		t.Fatal(err)
	}
	if n, err := CheckCounter(cfg, root); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	// Settings that went back as well do not leave it out in silence.
	if err := try(""); err == nil || !strings.Contains(err.Error(), "set KUO_COUNTER") {
		t.Fatal(err)
	}
	if err := try(config.NoCounter); err != nil {
		t.Fatal(err)
	}
	// Another witness can use the same place.
	_, second, _ := install(t)
	cfg.Counter = elsewhere
	testkit.Must(Open(Options{Config: cfg, Root: second})).Close()
	if err := try(elsewhere); err != nil {
		t.Fatal(err)
	}
	numbers, _ := filepath.Glob(filepath.Join(elsewhere, "atlas-????????????????"))
	if len(numbers) != 2 {
		t.Fatal(numbers)
	}
	// The place was lost. Someone decides and the witness continues.
	for _, path := range numbers {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := try(elsewhere); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatal(err)
	}
	if err := RenewCounter(cfg, root, nil); err != nil {
		t.Fatal(err)
	}
	if err := try(elsewhere); err != nil {
		t.Fatal(err)
	}
}
