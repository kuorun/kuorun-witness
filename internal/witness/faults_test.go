package witness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

func TestStorageFaultRecovers(t *testing.T) {
	for _, point := range []string{"next", "latest", "head"} {
		t.Run(point, func(t *testing.T) {
			w, log := running(t)
			s := w.main
			full := true
			s.persist = func(path string, data []byte) error {
				if full && strings.HasSuffix(path, point) {
					return syscall.ENOSPC
				}
				return durable.Write(path, data)
			}
			r := testkit.Post(w, again(log, 0))
			if r.Code != 503 || r.Header().Get("Retry-After") == "" || r.Body.Len() != 0 {
				t.Fatal("signature released without durable state", r.Code)
			}
			if testkit.Get(w, "/readyz").Code != 503 || testkit.Get(w, "/livez").Code != 204 {
				t.Fatal("probes during the fault")
			}
			// Space returns while nothing is signing.
			for !s.tryAcquire() {
				time.Sleep(time.Millisecond)
			}
			full = false
			s.release()
			testkit.Eventually(t, "recovery", func() bool { return testkit.Get(w, "/readyz").Code == 204 })
			if testkit.Post(w, again(log, 0)).Code != 200 {
				t.Fatal("no signature after recovery")
			}
			metrics := testkit.Get(w, "/metrics").Body.String()
			for _, line := range []string{"kuorun_faults_total{kind=\"storage\"} 1\n", "kuorun_fault{kind=\"storage\"} 0\n", "kuorun_recoveries_total 1\n"} {
				if !strings.Contains(metrics, line) {
					t.Error("missing", line)
				}
			}
			w.Close()
			open(t, s.root)
		})
	}
}

// The lock tells the next process that nobody else writes. It stays while a
// recovery of this one is still on the disk.
func TestCloseWaitsForRecovery(t *testing.T) {
	w, log := running(t)
	entered, finish := make(chan struct{}), make(chan struct{})
	writes := 0
	w.persist = func(path string, data []byte) error {
		switch writes++; writes {
		case 1:
			return syscall.ENOSPC
		case 2:
			close(entered)
			<-finish
		}
		return durable.Write(path, data)
	}
	if testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("no fault")
	}
	testkit.Eventually(t, "a recovery", func() bool {
		testkit.Get(w, "/readyz")
		select {
		case <-entered:
			return true
		default:
			return false
		}
	})
	closed := make(chan error, 1)
	go func() { closed <- w.Close() }()
	select {
	case <-closed:
		t.Fatal("closed during a recovery")
	case <-time.After(50 * time.Millisecond):
	}
	if lock, err := takeLock(w.root); err == nil {
		lock.Close()
		t.Fatal("lock released during a recovery")
	}
	close(finish)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	// A closed witness never writes again.
	if testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("signed without the lock")
	}
	next := open(t, w.root)
	if testkit.Post(next, grown(log, 1)).Code != 200 {
		t.Fatal("no signature after the restart")
	}
}

// An operation that does not end keeps the lock until the process does.
func TestCloseDuringStall(t *testing.T) {
	defer func(d time.Duration) { closeWait = d }(closeWait)
	closeWait = 20 * time.Millisecond
	w, _ := running(t)
	if !w.main.tryAcquire() {
		t.Fatal("busy")
	}
	if w.Close() == nil {
		t.Fatal("closed during an update")
	}
	if lock, err := takeLock(w.root); err == nil {
		lock.Close()
		t.Fatal("lock released during an update")
	}
	w.main.release()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// Altered evidence is never repaired by a retry.
func TestIntegrityFaultStaysClosed(t *testing.T) {
	w, log := running(t)
	s := w.main
	marker := read(t, w, installation.Marker)
	write(t, s.path(installation.Marker), make([]byte, 32))
	if testkit.Get(w, "/readyz").Code != 503 || s.breaker.kind() != integrityFault {
		t.Fatal("altered marker not detected")
	}
	write(t, s.path(installation.Marker), marker)
	time.Sleep(firstRetry + 100*time.Millisecond)
	if testkit.Get(w, "/readyz").Code != 503 || testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("integrity fault cleared without a restart")
	}
	s.breaker.trip(custody.ErrUnreachable)
	if s.breaker.kind() != integrityFault {
		t.Fatal("a later fault hid the evidence")
	}
}

func TestClockBehindLastCosignature(t *testing.T) {
	w, log := running(t)
	s := w.main
	state := read(t, w, installation.State)
	s.signedAt.Store(time.Now().Add(time.Hour).Unix())
	if testkit.Get(w, "/readyz").Code != 503 || testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("signed with an earlier time")
	}
	if !bytes.Equal(state, read(t, w, installation.State)) || s.breaker.kind() != healthy {
		t.Fatal("clock refusal changed the state")
	}
	if !strings.Contains(testkit.Get(w, "/metrics").Body.String(), "kuorun_clock_behind_seconds 3") {
		t.Fatal("clock not reported")
	}
	if err := AcceptClock(testkit.Config().Deployment, s.root); err != nil {
		t.Fatal(err)
	}
	if testkit.Get(w, "/readyz").Code != 204 || testkit.Post(w, again(log, 0)).Code != 200 {
		t.Fatal("operator decision ignored")
	}
	// The decision covered one checkpoint, not later clock changes.
	time.Sleep(1100 * time.Millisecond)
	if testkit.Post(w, again(log, 0)).Code != 200 {
		t.Fatal("normal operation did not return")
	}
	s.signedAt.Store(time.Now().Add(time.Hour).Unix())
	if testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("old decision reused")
	}
}

// A disk that stops answering must not take the probes with it.
func TestStalledStorage(t *testing.T) {
	w, log := running(t)
	s := w.main
	entered, finish := make(chan struct{}), make(chan struct{})
	first := true
	s.persist = func(path string, data []byte) error {
		if first {
			first = false
			close(entered)
			<-finish
		}
		return durable.Write(path, data)
	}
	reply := make(chan int, 1)
	go func() { reply <- testkit.Post(w, again(log, 0)).Code }()
	<-entered
	quick := func(path string, want int) {
		t.Helper()
		start := time.Now()
		if code := testkit.Get(w, path).Code; code != want || time.Since(start) > time.Second {
			t.Fatalf("%s returned %d after %s", path, code, time.Since(start))
		}
	}
	quick("/readyz", 204)
	quick("/metrics", 200)
	if w.Stalled() {
		t.Fatal("stalled too soon")
	}
	s.busy.mu.Lock()
	s.busy.since[s] = time.Now().Add(-stallAfter - time.Second)
	s.busy.mu.Unlock()
	if !w.Stalled() {
		t.Fatal("supervisor not told about the stall")
	}
	quick("/livez", 204)
	quick("/readyz", 503)
	quick("/metrics", 200)
	if testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("work admitted behind a stalled write")
	}
	close(finish)
	if code := <-reply; code != 200 {
		t.Fatal("delayed write lost", code)
	}
	quick("/readyz", 204)
}

func TestConflictEvidence(t *testing.T) {
	w, log := running(t)
	s := w.main
	for range 2 {
		if r := testkit.Post(w, again(log, 7)); r.Code != 422 || r.Body.Len() != 0 {
			t.Fatal("conflicting root", r.Code)
		}
	}
	files := testkit.Must(filepath.Glob(s.path(installation.Conflicts) + "/*.json"))
	if len(files) != 1 {
		t.Fatal("expected one record", files)
	}
	var c conflict
	if err := json.Unmarshal(testkit.Must(os.ReadFile(files[0])), &c); err != nil {
		t.Fatal(err)
	}
	a := testkit.Must(note.Open([]byte(c.Accepted), note.VerifierList(s.verifiers[0])))
	b := testkit.Must(note.Open([]byte(c.Conflicting), note.VerifierList(s.verifiers[0])))
	if a.Text == b.Text || c.Seen == 0 {
		t.Fatal("record does not prove two histories")
	}
	metrics := testkit.Get(w, "/metrics").Body.String()
	if !strings.Contains(metrics, "kuorun_conflicts_total 2\n") || !strings.Contains(metrics, "kuorun_conflict_evidence 1\n") {
		t.Fatal("conflict not reported")
	}
	for i := range byte(maxConflicts + 4) {
		testkit.Post(w, again(log, 100+i))
	}
	if n := ConflictFiles(s.root); n != maxConflicts {
		t.Fatal("unbounded evidence", n)
	}
	// The accepted history continues.
	if testkit.Get(w, "/readyz").Code != 204 || testkit.Post(w, again(log, 0)).Code != 200 {
		t.Fatal("conflict stopped the accepted history")
	}
}

func TestExternalKeyService(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote, root := testkit.NewLog(config.SampleLog), testkit.NewKMS(t), t.TempDir()
	keys := testkit.Keys(t, testkit.Must(custody.CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client)))
	if err := Match(d, root); err != nil {
		t.Fatal(err)
	}
	w := testkit.Must(Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client}))
	defer w.Close()
	s := w.main
	if r := testkit.Post(w, log.First()); r.Code != 200 {
		t.Fatal("failed remote signing", r.Code)
	}
	checkpoint := read(t, w, installation.State)
	if err := hybridPolicy(log, keys).Verify(d, checkpoint); err != nil {
		t.Fatal("C2SP interoperability", err)
	}
	unchanged := func() bool { return bytes.Equal(checkpoint, read(t, w, installation.State)) }
	remote.Down.Store(true)
	r := testkit.Post(w, again(log, 0))
	if r.Code < 500 || strings.Contains(r.Body.String(), "—") || !unchanged() || s.health() != unavailable {
		t.Fatalf("partial signature or state on provider failure: %d %s", r.Code, s.health())
	}
	// Still unreachable after the first retry, then back without a restart.
	time.Sleep(firstRetry + 200*time.Millisecond)
	if s.health() != unavailable || testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("recovered without the key service")
	}
	remote.Down.Store(false)
	testkit.Eventually(t, "key service", func() bool { return s.health() == ready })
	if code := testkit.Post(w, again(log, 0)).Code; code != 200 {
		t.Fatal("no signature after recovery", code)
	}
	// A signature that does not match the pinned key is not an outage.
	checkpoint = read(t, w, installation.State)
	remote.Forged.Store(true)
	if testkit.Post(w, again(log, 0)).Code != 503 || s.breaker.kind() != integrityFault || !unchanged() {
		t.Fatal("forged signature")
	}
	remote.Forged.Store(false)
	time.Sleep(firstRetry + 200*time.Millisecond)
	if s.health() != unavailable || testkit.Post(w, again(log, 0)).Code != 503 {
		t.Fatal("custody mismatch cleared without a restart")
	}
}

// A throttled call only fails its submission. A refused one stops signing and
// names the reason.
func TestKeyServiceAnswers(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote, root := testkit.NewLog(config.SampleLog), testkit.NewKMS(t), t.TempDir()
	testkit.Must(custody.CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client))
	w := testkit.Must(Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client}))
	defer w.Close()
	expect(t, w, log.First(), 200)
	answer := func(code string) { remote.Error.Store(&code) }
	answer("ThrottlingException")
	expect(t, w, again(log, 0), 503)
	if w.breaker.kind() != healthy {
		t.Fatal("a throttled call stopped the witness")
	}
	remote.Error.Store(nil)
	expect(t, w, again(log, 0), 200)
	answer("AccessDeniedException")
	expect(t, w, again(log, 0), 503)
	if w.breaker.kind() != custodyFault {
		t.Fatal("a refused key left the witness in service")
	}
	if err := w.custody(); !errors.Is(err, custody.ErrUnreachable) || !strings.Contains(err.Error(), "AccessDeniedException") || strings.Contains(err.Error(), "arn:") {
		t.Fatal("cause", err)
	}
}

// A cosignature with a time in the future would stop the log until then, so
// the witness compares its clock with the key service and signs nothing.
func TestClockAhead(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote, root := testkit.NewLog(config.SampleLog), testkit.NewKMS(t), t.TempDir()
	testkit.Must(custody.CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client))
	w := testkit.Must(Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client}))
	defer w.Close()
	remote.Behind.Store(20)
	expect(t, w, log.First(), 200)
	before := read(t, w, installation.State)
	for _, seconds := range []int64{3600, -3600} {
		remote.Behind.Store(seconds)
		r := testkit.Post(w, again(log, 0))
		if r.Code != 503 || strings.Contains(r.Body.String(), "—") || !bytes.Equal(before, read(t, w, installation.State)) {
			t.Fatal("signed with a wrong clock", r.Code)
		}
		if w.breaker.kind() != clockFault || !strings.Contains(testkit.Get(w, "/metrics").Body.String(), "kuorun_fault{kind=\"clock\"} 1\n") {
			t.Fatal("the reason is not reported", faultNames[w.breaker.kind()])
		}
		remote.Behind.Store(0)
		testkit.Eventually(t, "clock", func() bool { return testkit.Get(w, "/readyz").Code == 204 })
	}
	expect(t, w, again(log, 0), 200)
	w.Close()
	// Nor does it start with that clock.
	remote.Behind.Store(3600)
	if _, err := Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client}); !errors.Is(err, custody.ErrClock) {
		t.Fatal("started with a wrong clock", err)
	}
}

// A guard volume that does not answer is a fault. Reported as maintenance, it
// would look like a decision of the operator.
func TestLostGuardIsNotMaintenance(t *testing.T) {
	w, log := running(t)
	guard := filepath.Dir(w.main.path(installation.Marker))
	away := guard + ".away"
	if err := errors.Join(os.Rename(guard, away), os.WriteFile(guard, nil, 0600)); err != nil {
		t.Fatal(err)
	}
	if state := w.main.health(); state != unavailable || w.breaker.kind() != storageFault {
		t.Fatal("reported as", state, faultNames[w.breaker.kind()])
	}
	expect(t, w, again(log, 0), 503)
	if err := errors.Join(os.Remove(guard), os.Rename(away, guard)); err != nil {
		t.Fatal(err)
	}
	testkit.Eventually(t, "recovery", func() bool { return testkit.Get(w, "/readyz").Code == 204 })
	expect(t, w, again(log, 0), 200)
}

// The client learns when it is worth trying again.
func TestWaitingTime(t *testing.T) {
	w, log := running(t)
	after := func() string {
		t.Helper()
		r := testkit.Post(w, again(log, 0))
		if r.Code != 503 {
			t.Fatal("work accepted", r.Code)
		}
		return r.Header().Get("Retry-After")
	}
	if err := Drain(w.root); err != nil {
		t.Fatal(err)
	}
	if got := after(); got != "30" {
		t.Fatal("maintenance", got)
	}
	if err := Resume(testkit.Config().Deployment, w.root); err != nil {
		t.Fatal(err)
	}
	w.breaker.trip(syscall.ENOSPC)
	if got := after(); got != "1" {
		t.Fatal("first retry of a fault", got)
	}
}

// What is not on the disk yet is not shown to anyone.
func TestPublicReadIsDurable(t *testing.T) {
	log, root, _ := install(t)
	cfg := testkit.Config()
	cfg.Reads = true
	w := testkit.Must(Open(Options{Config: cfg, Root: root}))
	defer w.Close()
	expect(t, w, log.First(), 200)
	before := testkit.Get(w, public(log.Origin)).Body.String()
	var broken atomic.Bool
	broken.Store(true)
	w.persist = func(path string, data []byte) error {
		// The new name is visible, but its directory could not be synced.
		if err := durable.Write(path, data); err != nil || !broken.Load() || !strings.HasSuffix(path, "latest") {
			return err
		}
		return syscall.EIO
	}
	expect(t, w, grown(log, 1), 503)
	retried := time.Now().Add(firstRetry + 500*time.Millisecond)
	for time.Now().Before(retried) {
		testkit.Get(w, "/readyz")
		if got := testkit.Get(w, public(log.Origin)).Body.String(); got != before {
			t.Fatal("published before it was durable")
		}
		time.Sleep(20 * time.Millisecond)
	}
	broken.Store(false)
	testkit.Eventually(t, "recovery", func() bool { return testkit.Get(w, "/readyz").Code == 204 })
	if got := testkit.Get(w, public(log.Origin)).Body.String(); got == before {
		t.Fatal("the completed update is not published")
	}
}

// An observer that reads during a storage fault sees an unfinished update, not
// altered evidence.
func TestMonitorDuringStorageFault(t *testing.T) {
	w, log := running(t)
	var full atomic.Bool
	full.Store(true)
	w.persist = func(path string, data []byte) error {
		if full.Load() && strings.HasSuffix(path, "head") {
			return syscall.ENOSPC
		}
		return durable.Write(path, data)
	}
	expect(t, w, grown(log, 1), 503)
	if code := testkit.Get(w.Monitor(true), public(log.Origin)).Code; code != 503 || w.breaker.kind() != storageFault {
		t.Fatal(code, faultNames[w.breaker.kind()])
	}
	full.Store(false)
	testkit.Eventually(t, "recovery", func() bool { return testkit.Get(w, "/readyz").Code == 204 })
}

// The second history counts even if the client starts from another size.
func TestConflictFromAnotherSize(t *testing.T) {
	w, log := running(t)
	expect(t, w, grown(log, 1), 200)
	expect(t, w, grown(log, 1), 409)
	if n := ConflictFiles(w.root); n != 0 {
		t.Fatal("a late client is not a conflict", n)
	}
	expect(t, w, grown(log, 2), 409)
	if n := ConflictFiles(w.root); n != 1 {
		t.Fatal("evidence lost", n)
	}
}

func TestMalformedTree(t *testing.T) {
	d := testkit.Config().Deployment
	main, other, remote, root := testkit.NewLog(config.SampleLog), testkit.NewLog("example.org/other"), testkit.NewKMS(t), t.TempDir()
	testkit.Must(custody.CreateKMS(d, root, "atlas", main.Key, remote.Pins, remote.Client))
	cfg := testkit.Config()
	cfg.LogLists = filepath.Join(t.TempDir(), "logs")
	write(t, cfg.LogLists, testkit.List(100, other))
	w := testkit.Must(Open(Options{Config: cfg, Root: root, KMS: remote.Client}))
	defer w.Close()
	w.refresh(context.Background())
	expect(t, w, main.First(), 200)
	for _, root := range [][]byte{nil, []byte("x"), make([]byte, 31), make([]byte, 33)} {
		expect(t, w, testkit.Submission(0, nil, other.Checkpoint(1, root)), 400)
	}
	if w.breaker.kind() != healthy {
		t.Fatal("a malformed checkpoint stopped the witness")
	}
	expect(t, w, again(main, 0), 200)
	expect(t, w, other.First(), 200)
}
