package witness

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/counter"
	"kuo.run/witness/internal/custody"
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

	// From then on the keys are not even asked.
	w.breaker.recovered(w.breaker.trips, covered, func() {})
	if err := w.main.update(context.Background(), func([]byte) ([]byte, error) {
		t.Error("asked the keys after the limit")
		return cosigned, nil
	}); err == nil {
		t.Fatal("updated after the limit")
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
	// held stops the next write until the channel of the test closes. asked says
	// that the write is waiting.
	held  atomic.Pointer[chan struct{}]
	asked chan struct{}
}

var errCut = errors.New("no route to the place outside")

func (l *line) Read(ctx context.Context) (string, string, error) {
	if l.cut.Load() {
		return "", "", errCut
	}
	return l.Place.Read(ctx)
}

func (l *line) Write(ctx context.Context, value, version string) (string, error) {
	if held := l.held.Load(); held != nil {
		l.asked <- struct{}{}
		<-*held
	}
	if l.cut.Load() {
		return "", errCut
	}
	return l.Place.Write(ctx, value, version)
}

// hold makes the next advance wait for an answer that does not arrive. The
// functions let it go and return what the advance said.
func hold(t *testing.T, w *Witness, l *line) (release func() error) {
	t.Helper()
	held := make(chan struct{})
	l.asked = make(chan struct{})
	l.held.Store(&held)
	ended := make(chan error, 1)
	go func() { ended <- w.outside.advance(context.Background()) }()
	<-l.asked
	l.held.Store(nil)
	return func() error { close(held); return <-ended }
}

// retry asks for an attempt to recover without waiting for its delay.
func retry(w *Witness) bool {
	w.breaker.mu.Lock()
	w.breaker.retry = time.Time{}
	w.breaker.mu.Unlock()
	return w.available()
}

// A request without an answer covers nothing. The limit goes on meanwhile.
func TestLimitPassesDuringARequest(t *testing.T) {
	log, first, way, _ := twins(t)
	if code := testkit.Post(first, again(log, 0)).Code; code != 200 {
		t.Fatal(code)
	}
	first.outside.signed(time.Now().Add(-countLimit + 300*time.Millisecond))
	release := hold(t, first, way)
	if first.outside.behind(time.Now()) < countLimit-time.Second {
		t.Error("the request made the first cosignature younger")
	}
	testkit.Eventually(t, "the limit", func() bool { return first.outside.behind(time.Now()) >= countLimit })
	before := files(t, first.root)
	for range 5 {
		if code := testkit.Post(first, grown(log, 1)).Code; code != 503 {
			t.Fatal("signed after the limit while a request had no answer", code)
		}
		// Nor does an attempt to recover open it.
		retry(first)
		time.Sleep(2 * time.Millisecond)
	}
	if after := files(t, first.root); after["/state/latest"] != before["/state/latest"] {
		t.Fatal("stored a checkpoint after the limit")
	}
	way.cut.Store(true)
	if err := release(); err == nil {
		t.Fatal("advanced without an answer")
	}
	if first.outside.behind(time.Now()) < countLimit || retry(first) {
		t.Fatal("a failed request covered something")
	}
	way.cut.Store(false)
	advance(t, first)
	testkit.Eventually(t, "signing again", func() bool { return retry(first) })
	if code := testkit.Post(first, grown(log, 1)).Code; code != 200 {
		t.Fatal(code)
	}
}

// The client of the place gives up in the end, and meanwhile nothing is signed.
func TestPlaceOutsideIsSilent(t *testing.T) {
	log, root, _ := install(t)
	remote := testkit.NewS3()
	w := testkit.Must(counted(t, root, remote))
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	interval, answer := countEvery, countWait
	countEvery, countWait = time.Millisecond, 50*time.Millisecond
	defer func() { countEvery, countWait = interval, answer }()
	w.outside.signed(time.Now().Add(-countLimit))
	remote.Silent.Store(true)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); w.advanceCounter(ctx) }()
	defer func() { stop(); <-ended }()
	// Several requests begin and end without an answer.
	for end := time.Now().Add(400 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if retry(w) {
			t.Fatal("recovered without an answer")
		}
		if code := testkit.Post(w, grown(log, 1)).Code; code != 503 {
			t.Fatal("signed without an answer", code)
		}
	}
	remote.Silent.Store(false)
	testkit.Eventually(t, "signing again", func() bool { return retry(w) })
	if code := testkit.Post(w, grown(log, 1)).Code; code != 200 {
		t.Fatal(code)
	}
}

// The witness has to stop while a cosignature is being stored. It stays on the
// disk and does not leave.
func TestStopWhileStoring(t *testing.T) {
	for name, stop := range map[string]func(*Witness){
		"integrity": func(w *Witness) { w.breaker.trip(errIntegrity) },
		"limit":     func(w *Witness) { w.outside.signed(time.Now().Add(-countLimit)) },
	} {
		t.Run(name, func(t *testing.T) {
			log, first, _, _ := twins(t)
			persist := first.persist
			first.persist = func(path string, data []byte) error {
				if strings.HasSuffix(path, "head") {
					stop(first)
				}
				return persist(path, data)
			}
			r := testkit.Post(first, grown(log, 1))
			if r.Code != 503 || strings.Contains(r.Body.String(), "—") {
				t.Fatal("the cosignature left", r.Code)
			}
			if size := first.main.treeSize.Load(); size != 2 {
				t.Fatal("size", size)
			}
		})
	}
}

// A cosignature that did not leave with its answer does not leave by the public
// reading either, until the witness may sign again.
func TestWithheldCheckpointIsNotServed(t *testing.T) {
	for name, stop := range map[string]func(*Witness){
		"integrity": func(w *Witness) { w.breaker.trip(errIntegrity) },
		"limit":     func(w *Witness) { w.outside.signed(time.Now().Add(-countLimit)) },
	} {
		t.Run(name, func(t *testing.T) {
			log, root, _ := install(t)
			remote := testkit.NewS3()
			cfg := testkit.Config()
			cfg.Reads = true
			start := func() *Witness {
				w := testkit.Must(Open(Options{Config: cfg, Root: root, Outside: counter.Bucket(remote.Client, "example-bucket", "atlas")}))
				t.Cleanup(func() { w.Close() })
				return w
			}
			w := start()
			if code := testkit.Post(w, log.First()).Code; code != 200 {
				t.Fatal(code)
			}
			advance(t, w)
			path := public(log.Origin)
			before := testkit.Get(w.Public(), path)
			if before.Code != 200 || !strings.Contains(before.Body.String(), log.Origin+"\n1\n") {
				t.Fatal(before.Code, before.Body)
			}
			// old accepts the previous checkpoint or none, on both addresses.
			old := func(when string) {
				t.Helper()
				for _, h := range []http.Handler{w.Public(), w.Monitor(true)} {
					r := testkit.Get(h, path)
					if r.Code == 200 && r.Body.String() != before.Body.String() || r.Code == 200 && r.Header().Get("ETag") != "" && r.Header().Get("ETag") != before.Header().Get("ETag") {
						t.Fatal("served what was withheld", when, r.Body)
					}
				}
			}

			remote.Down.Store(true)
			persist := w.persist
			w.persist = func(path string, data []byte) error {
				if strings.HasSuffix(path, "head") {
					stop(w)
				}
				return persist(path, data)
			}
			if r := testkit.Post(w, grown(log, 1)); r.Code != 503 {
				t.Fatal("the cosignature left", r.Code)
			}
			w.persist = persist
			old("after the answer")
			for range 20 {
				retry(w)
				old("while it cannot recover")
				time.Sleep(time.Millisecond)
			}

			remote.Down.Store(false)
			if name == "limit" {
				advance(t, w)
				testkit.Eventually(t, "recovery", func() bool { return retry(w) })
			} else {
				for range 20 {
					retry(w)
					old("before the restart")
				}
				w.Close()
				w = start()
			}
			// The number has confirmed these volumes, so it may be served now.
			if r := testkit.Get(w.Public(), path); r.Code != 200 || !strings.Contains(r.Body.String(), log.Origin+"\n2\n") {
				t.Fatal("not served after the recovery", r.Code, r.Body)
			}
		})
	}
}

// The attempt to recover ends well, but an integrity fault arrived meanwhile.
func TestWithheldCheckpointAndALaterFault(t *testing.T) {
	log, root, _ := install(t)
	cfg := testkit.Config()
	cfg.Reads = true
	w := testkit.Must(Open(Options{Config: cfg, Root: root, Outside: counter.Bucket(testkit.NewS3().Client, "example-bucket", "atlas")}))
	defer w.Close()
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	persist := w.persist
	during := func(act func()) {
		w.persist = func(path string, data []byte) error {
			if strings.HasSuffix(path, "head") {
				act()
			}
			return persist(path, data)
		}
	}
	during(func() { w.outside.signed(time.Now().Add(-countLimit)) })
	if code := testkit.Post(w, grown(log, 1)).Code; code != 503 {
		t.Fatal(code)
	}
	advance(t, w)
	during(func() { w.breaker.trip(errIntegrity) })
	retry(w)
	testkit.Eventually(t, "the fault", func() bool { return w.breaker.kind() == integrityFault })
	w.updates.Lock() // The attempt has ended.
	w.updates.Unlock()
	if r := testkit.Get(w.Public(), public(log.Origin)); strings.Contains(r.Body.String(), log.Origin+"\n2\n") {
		t.Fatal("served with an integrity fault")
	}
}

// reading opens a witness that anyone may read, with one signed checkpoint.
func reading(t *testing.T) (log *testkit.Log, remote *testkit.S3, w *Witness, get func() (size, etag string)) {
	t.Helper()
	log, root, _ := install(t)
	remote = testkit.NewS3()
	cfg := testkit.Config()
	cfg.Reads = true
	w = testkit.Must(Open(Options{Config: cfg, Root: root, Outside: counter.Bucket(remote.Client, "example-bucket", "atlas")}))
	t.Cleanup(func() { w.Close() })
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
	advance(t, w)
	return log, remote, w, func() (string, string) {
		r := testkit.Get(w.Public(), public(log.Origin))
		_, rest, _ := strings.Cut(r.Body.String(), "\n")
		size, _, _ := strings.Cut(rest, "\n")
		return size, r.Header().Get("ETag")
	}
}

// The disk reports an error, but what it was writing is there. Nothing was
// answered, and the recovery finds it. It has the age of its update.
func TestInterruptedWriteHasAnAge(t *testing.T) {
	for _, file := range []string{"latest", "head"} {
		t.Run(file, func(t *testing.T) {
			log, remote, w, get := reading(t)
			_, before := get()
			remote.Down.Store(true)
			persist := w.persist
			w.persist = func(path string, data []byte) error {
				if strings.HasSuffix(path, file) {
					return errors.Join(persist(path, data), syscall.EIO)
				}
				return persist(path, data)
			}
			if code := testkit.Post(w, grown(log, 1)).Code; code != 503 {
				t.Fatal(code)
			}
			if w.outside.behind(time.Now()) == 0 {
				t.Error("what may be stored has no age")
			}
			w.persist = persist
			w.outside.signed(time.Now().Add(-countLimit))
			for range 20 {
				if retry(w) {
					t.Fatal("recovered after the limit")
				}
				if size, etag := get(); size != "1" || etag != before {
					t.Fatal("served without cover", size)
				}
				time.Sleep(time.Millisecond)
			}
			remote.Down.Store(false)
			advance(t, w)
			testkit.Eventually(t, "recovery", func() bool { return retry(w) })
			// Nobody submitted it again.
			if size, etag := get(); size != "2" || etag == before {
				t.Fatal("not served once it is covered", size)
			}
		})
	}
}

// Within the limit it may be served, and its age goes on.
func TestInterruptedWriteWithinTheLimit(t *testing.T) {
	log, remote, w, get := reading(t)
	remote.Down.Store(true)
	persist := w.persist
	w.persist = func(path string, data []byte) error {
		if strings.HasSuffix(path, "head") {
			return errors.Join(persist(path, data), syscall.EIO)
		}
		return persist(path, data)
	}
	if code := testkit.Post(w, grown(log, 1)).Code; code != 503 {
		t.Fatal(code)
	}
	w.persist = persist
	testkit.Eventually(t, "recovery", func() bool { return retry(w) })
	if size, _ := get(); size != "2" || w.outside.behind(time.Now()) == 0 {
		t.Fatal("size", size, "behind", w.outside.behind(time.Now()))
	}
}

func covered() error { return nil }

// Allowing a signature and publishing its checkpoint is one step. A fault comes
// before it, and then nothing is published, or after it.
func TestFaultWhilePublishing(t *testing.T) {
	for _, name := range []string{"update", "recovery"} {
		t.Run(name, func(t *testing.T) {
			_, _, w, get := reading(t)
			b := &w.breaker
			allow := func(check func() error, publish func()) bool { return b.allow(check, publish) }
			if name == "recovery" {
				b.trip(errUncovered)
				allow = func(check func() error, publish func()) bool {
					_, trips := b.due()
					return b.recovered(trips, check, publish)
				}
			}
			_, before := get()
			second, third := publish([]byte("log\n2\n")), publish([]byte("log\n3\n"))
			w.main.withheld = second
			arrived := make(chan struct{})
			if !allow(func() error {
				go func() { b.trip(errIntegrity); close(arrived) }()
				return nil
			}, func() {
				// It is allowed now, and the fault is already on its way.
				select {
				case <-arrived:
					t.Error("a fault arrived before the publication")
				case <-time.After(30 * time.Millisecond):
				}
				if size, etag := get(); size != "1" || etag != before {
					t.Error("served too early", size)
				}
				w.show()
			}) {
				t.Fatal("not allowed")
			}
			<-arrived
			w.main.withheld = third
			if b.kind() != integrityFault || allow(covered, w.show) {
				t.Fatal("allowed after the fault")
			}
			if size, etag := get(); size != "2" || etag != second.etag {
				t.Fatal("published after the fault", size)
			}
		})
	}
	_, _, w, get := reading(t)
	w.main.withheld = publish([]byte("log\n2\n"))
	if w.breaker.allow(func() error { return errUncovered }, w.show) || w.breaker.kind() != counterFault {
		t.Fatal("allowed without cover")
	}
	if size, _ := get(); size != "1" {
		t.Fatal("published without cover")
	}
}

// The number can advance between the interruption and the recovery. What the
// recovery writes again is not in it.
func TestRecoveryAfterAnAdvance(t *testing.T) {
	log, _, w, get := reading(t)
	persist := w.persist
	w.persist = func(path string, data []byte) error {
		if strings.HasSuffix(path, "latest") {
			return errors.Join(persist(path, data), syscall.EIO)
		}
		return persist(path, data)
	}
	if code := testkit.Post(w, grown(log, 1)).Code; code != 503 {
		t.Fatal(code)
	}
	advance(t, w)
	if w.outside.behind(time.Now()) != 0 {
		t.Fatal("not covered")
	}
	w.persist = persist
	testkit.Eventually(t, "recovery", func() bool { return retry(w) })
	if size, _ := get(); size != "2" || w.outside.behind(time.Now()) == 0 {
		t.Fatal("size", size, "behind", w.outside.behind(time.Now()))
	}
}

// A log that was closed publishes nothing when the others recover.
func TestClosedLogPublishesNothing(t *testing.T) {
	_, _, w, get := reading(t)
	_, before := get()
	w.main.withheld = publish([]byte("another"))
	w.main.closed.Store(true)
	w.show()
	if _, etag := get(); etag != before || w.main.withheld != nil {
		t.Fatal("published by a closed log")
	}
}

// What is signed while the number travels is not in the number.
func TestSignedDuringARequest(t *testing.T) {
	log, first, way, _ := twins(t)
	if code := testkit.Post(first, again(log, 0)).Code; code != 200 {
		t.Fatal(code)
	}
	first.outside.signed(time.Now().Add(-time.Minute))
	release := hold(t, first, way)
	if code := testkit.Post(first, grown(log, 1)).Code; code != 200 {
		t.Fatal(code)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if behind := first.outside.behind(time.Now()); behind == 0 || behind > 10*time.Second {
		t.Fatal("behind", behind)
	}
	advance(t, first)
	if first.outside.behind(time.Now()) != 0 {
		t.Fatal("not covered")
	}
}

// Another fault can arrive while the witness recovers from one. It stays, and
// evidence that does not match stays for good.
func TestFaultDuringARecovery(t *testing.T) {
	for name, meanwhile := range map[string]error{"integrity": errIntegrity, "custody": custody.ErrUnreachable, "counter": errUncovered} {
		t.Run(name, func(t *testing.T) {
			log, first, _, _ := twins(t)
			writing, goOn := make(chan struct{}), make(chan struct{})
			var once sync.Once
			persist := first.persist
			first.persist = func(path string, data []byte) error {
				once.Do(func() { close(writing); <-goOn })
				return persist(path, data)
			}
			first.breaker.trip(errUncovered)
			retry(first)
			<-writing
			first.breaker.trip(meanwhile)
			close(goOn)
			// The attempt ends when it gives the updates back.
			first.updates.Lock()
			first.updates.Unlock()
			if kind := first.breaker.kind(); faultNames[kind] != name {
				t.Fatal("the recovery left", faultNames[kind])
			}
			if code := testkit.Post(first, grown(log, 1)).Code; code != 503 {
				t.Fatal("signed", code)
			}
			recovered := func() bool { return retry(first) }
			if name != "integrity" {
				testkit.Eventually(t, "recovery", recovered)
				return
			}
			for range 20 {
				if recovered() {
					t.Fatal("a recovery cleared the integrity fault")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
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
