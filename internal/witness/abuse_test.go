package witness

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

// withSignatures adds signatures of keys that nobody knows to a submission.
func withSignatures(body string, n int) string {
	for i := range n {
		body += fmt.Sprintf("— other-%d.example %s\n", i, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 68)))
	}
	return body
}

// A checkpoint can bring as many signatures as the format allows. They take
// neither the room of the cosignatures nor that of the state.
func TestSignaturesOfOthers(t *testing.T) {
	w, log := running(t)
	clean := len(read(t, w, installation.State))
	reply := expect(t, w, withSignatures(again(log, 0), 99), 200)
	if strings.Count(reply, "\n") != 2 || strings.Contains(reply, "other-") {
		t.Fatalf("%q", reply)
	}
	if state := read(t, w, installation.State); len(state) != clean || bytes.Contains(state, []byte("other-")) {
		t.Fatal("signatures of others stored", len(state), clean)
	}
	if code := testkit.Post(w, withSignatures(again(log, 0), 100)).Code; code < 400 || code >= 500 {
		t.Fatal("more signatures than the format allows", code)
	}
	expect(t, w, withSignatures(again(log, 7), 99), 422)
	files := testkit.Must(filepath.Glob(w.main.path(installation.Conflicts) + "/*.json"))
	if len(files) != 1 || bytes.Contains(testkit.Must(os.ReadFile(files[0])), []byte("other-")) {
		t.Fatal("signatures of others in the evidence", files)
	}
	// Only the log can sign its checkpoints.
	forged := testkit.NewLog(log.Origin)
	expect(t, w, withSignatures(again(forged, 0), 3), 403)
}

// Refused submissions say nothing about the health of the witness.
func TestErrorsAreFaults(t *testing.T) {
	w, log := running(t)
	for body, want := range map[string]int{
		again(testkit.NewLog(log.Origin), 0):       403,
		testkit.NewLog("example.org/none").First(): 404,
		again(log, 9): 422,
		log.First():   409,
		"old 1\n":     400,
	} {
		expect(t, w, body, want)
	}
	metric(t, w, "kuorun_errors_total 0")
	w.persist = func(string, []byte) error { return os.ErrPermission }
	expect(t, w, again(log, 0), 503)
	metric(t, w, "kuorun_errors_total 1")
}

// Whoever leaves before the answer has already used both keys.
func TestCancelledGuestIsCounted(t *testing.T) {
	one := testkit.NewLog("example.org/one")
	l := withList(t, one)
	expect(t, l, one.First(), 200)
	s := l.find(one.Origin)
	ctx, cancel := context.WithCancel(t.Context())
	sent := submission{checkpoint: []byte(one.Checkpoint(1, make([]byte, 32))), old: 1, size: 1, guest: true}
	err := s.update(context.WithValue(ctx, submissionKey{}, sent), func(accepted []byte) ([]byte, error) {
		cancel()
		return accepted, nil
	})
	if err == nil {
		t.Fatal("the client had left")
	}
	metric(t, l, "kuorun_public_used_rpm 2")
}

// The submissions of one log cannot hold the places of the others.
func TestWaitingGuests(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	expect(t, l, one.First(), 200)
	s := l.find(one.Origin)
	if !s.tryAcquire() {
		t.Fatal("turn in use")
	}
	replies := make(chan int, maxWaiting)
	for range maxWaiting {
		go func() { replies <- testkit.Post(l, again(one, 0)).Code }()
	}
	testkit.Eventually(t, "submissions that wait", func() bool { return s.waiting.Load() == maxWaiting })
	begin := time.Now()
	for range 5 {
		expect(t, l, again(one, 0), 503)
	}
	expect(t, l, two.First(), 200)
	if time.Since(begin) > turnWait/2 {
		t.Fatal("waited for the turn of another", time.Since(begin))
	}
	s.release()
	for range maxWaiting {
		if code := <-replies; code != 200 {
			t.Fatal(code)
		}
	}
	if n := s.waiting.Load(); n != 0 {
		t.Fatal("places left", n)
	}
}

func TestConflictsOfListedLogs(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one, two)
	expect(t, l, one.First(), 200)
	expect(t, l, two.First(), 200)
	messages := capture(t)
	for i := range byte(maxListedConflicts + 6) {
		expect(t, l, again(one, 100+i), 422)
	}
	expect(t, l, again(two, 100), 422)
	if n := ConflictFiles(l.root); n != maxListedConflicts+1 {
		t.Fatal("records", n)
	}
	if n := strings.Count(messages.String(), "log presented two histories"); n != maxListedConflicts+1 {
		t.Fatal("messages", n)
	}
	expect(t, l, again(one, 0), 200)
}

// The messages of the process while a test runs.
func capture(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &out
}

// The same list, read a thousand times, writes one message.
func TestRefusalsAreReportedOnce(t *testing.T) {
	l := withList(t)
	messages := capture(t)
	read := func(ignored, reported int, logs ...*testkit.Log) {
		t.Helper()
		l.publish(t, logs...)
		for range 3 {
			if !l.refresh(t.Context()) {
				t.Fatal("list not read")
			}
		}
		metric(t, l, fmt.Sprintf("kuorun_log_list_ignored %d", ignored))
		if n := strings.Count(messages.String(), "logs not followed"); n != reported {
			t.Fatalf("%d messages, want %d in\n%s", n, reported, messages)
		}
	}
	self := testkit.NewLog("atlas") // The name of the witness.
	read(1, 1, self)
	read(0, 1)
	read(1, 2, self)
	read(1, 2, testkit.NewLog("example.org/one"), self)
}

// A log that is closed does not stop what the lists say about the others.
func TestListWithAClosedLog(t *testing.T) {
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	l := withList(t, one)
	expect(t, l, one.First(), 200)
	s := l.find(one.Origin)
	write(t, s.path(installation.Marker), make([]byte, 32))
	expect(t, l, again(one, 0), 503)
	testkit.Eventually(t, "the other logs", func() bool { return s.closed.Load() })
	before := testkit.Must(os.ReadFile(s.path(installation.Entry)))
	write(t, l.file, testkit.List(7, one, two))
	if !l.refresh(t.Context()) {
		t.Fatal("list not read")
	}
	expect(t, l, two.First(), 200)
	if !bytes.Equal(before, testkit.Must(os.ReadFile(s.path(installation.Entry)))) {
		t.Fatal("wrote next to the evidence")
	}
}

// goBack returns both volumes to an earlier moment, as a snapshot of a machine
// does, and tells how to do it.
func goBack(t *testing.T, s *store) func() {
	t.Helper()
	saved := map[string][]byte{}
	for _, name := range []string{installation.State, installation.Marker} {
		saved[name] = testkit.Must(os.ReadFile(s.path(name)))
	}
	return func() {
		t.Helper()
		for name, data := range saved {
			write(t, s.path(name), data)
		}
	}
}

// Both volumes match when they go back together. Only the memory of the process
// knows that there was a later checkpoint.
func TestVolumesGoBackTogether(t *testing.T) {
	for name, notice := range map[string]func(*testing.T, *Witness, *testkit.Log){
		"probe":  func(t *testing.T, w *Witness, _ *testkit.Log) { testkit.Get(w, "/readyz") },
		"update": func(t *testing.T, w *Witness, log *testkit.Log) { expect(t, w, grown(log, 2), 503) },
	} {
		t.Run(name, func(t *testing.T) {
			w, log := running(t)
			back := goBack(t, w.main)
			expect(t, w, grown(log, 1), 200)
			back()
			notice(t, w, log)
			if w.main.breaker.kind() != integrityFault {
				t.Fatal("another history could be signed")
			}
			expect(t, w, grown(log, 2), 503)
			if testkit.Get(w, "/readyz").Code != 503 {
				t.Fatal("still ready")
			}
		})
	}
	t.Run("recovery", func(t *testing.T) {
		w, log := running(t)
		s := w.main
		back := goBack(t, s)
		expect(t, w, grown(log, 1), 200)
		s.persist = func(string, []byte) error { return os.ErrPermission }
		_, checkpoint, _ := strings.Cut(grown(log, 1), "\n\n")
		expect(t, w, testkit.Submission(2, nil, checkpoint), 503)
		for !s.tryAcquire() {
			time.Sleep(time.Millisecond)
		}
		back()
		s.persist = durable.Write
		s.release()
		testkit.Eventually(t, "the fault", func() bool {
			testkit.Get(w, "/readyz") // Each probe can start a recovery.
			return s.breaker.kind() == integrityFault
		})
		expect(t, w, grown(log, 2), 503)
	})
	t.Run("log from a list", func(t *testing.T) {
		one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
		l := withList(t, one, two)
		expect(t, l, one.First(), 200)
		expect(t, l, two.First(), 200)
		back := goBack(t, l.find(one.Origin))
		expect(t, l, grown(one, 1), 200)
		back()
		expect(t, l, grown(one, 2), 503)
		testkit.Eventually(t, "the other logs", func() bool { return testkit.Get(l, "/readyz").Code == 204 })
		expect(t, l, grown(one, 2), 503)
		expect(t, l, again(two, 0), 200)
		metric(t, l, "kuorun_logs_closed 1")
	})
}

// A volume that does not answer cannot hold the probes, not even the first one.
func TestProbesOfABlockedVolume(t *testing.T) {
	w, _ := running(t)
	finish, asked := make(chan struct{}), 0
	health := w.probe.ask
	w.probe.ask = func() string { asked++; <-finish; return health() }
	begin := time.Now()
	replies := make(chan int)
	handlers := []http.Handler{w, w.Public(), w.Monitor(true)}
	for i := range 60 {
		go func() { replies <- testkit.Get(handlers[i%len(handlers)], "/readyz").Code }()
	}
	for range 60 {
		if code := <-replies; code != 503 {
			t.Fatal(code)
		}
	}
	metric(t, w, "kuorun_ready 0")
	metric(t, w, "kuorun_unavailable 1")
	if took := time.Since(begin); took > 5*probeWait {
		t.Fatal("probes held", took)
	}
	close(finish)
	testkit.Eventually(t, "the volume", func() bool { return testkit.Get(w, "/readyz").Code == 204 })
	if asked > 10 {
		t.Fatal("questions that pile up", asked)
	}
}

// What a killed write leaves is removed at the next start, unless the witness
// refuses to open.
func TestUnfinishedWritesAreRemoved(t *testing.T) {
	one := testkit.NewLog("example.org/one")
	l := withList(t, one)
	expect(t, l, l.main.First(), 200)
	expect(t, l, one.First(), 200)
	var left []string
	for _, s := range []*store{l.Witness.main, l.find(one.Origin)} {
		for _, name := range []string{installation.State, installation.Marker} {
			path := filepath.Join(filepath.Dir(s.path(name)), ".pending123")
			if err := os.WriteFile(path, []byte("half"), 0600); err != nil {
				t.Fatal(err)
			}
			left = append(left, path)
		}
	}
	there := func() (n int) {
		for _, path := range left {
			if _, err := os.Stat(path); err == nil {
				n++
			}
		}
		return n
	}
	marker := l.Witness.main.path(installation.Marker)
	l.Close()
	good := testkit.Must(os.ReadFile(marker))
	write(t, marker, make([]byte, 32))
	if _, err := Open(Options{Config: l.cfg, Root: l.root}); err == nil || there() != len(left) {
		t.Fatal("evidence removed", err, there())
	}
	write(t, marker, good)
	l.start(t)
	if n := there(); n != 0 {
		t.Fatal("files left", n)
	}
	expect(t, l, again(one, 0), 200)
}
