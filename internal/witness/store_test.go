package witness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

// Every combination of old and new files on the two volumes. Only the exact
// update that was in progress may continue.
func TestUnfinishedUpdateCannotRollBack(t *testing.T) {
	w, log := running(t)
	files := []string{installation.State, installation.Marker, installation.Transition}
	snapshot := func() (out [3][]byte) {
		for i, file := range files {
			out[i] = read(t, w, file)
		}
		return
	}
	first := snapshot()
	// Cosignature times have one second of resolution.
	time.Sleep(1100 * time.Millisecond)
	if testkit.Post(w, again(log, 0)).Code != 200 {
		t.Fatal("second write")
	}
	second := snapshot()
	w.Close()
	for i := range files {
		if bytes.Equal(first[i], second[i]) {
			t.Fatal("update left a file unchanged", files[i])
		}
	}
	for mask := range 8 {
		var state [3][]byte
		for i, file := range files {
			state[i] = first[i]
			if mask&(1<<i) != 0 {
				state[i] = second[i]
			}
			write(t, w.main.path(file), state[i])
		}
		newState, newHead, newNext := mask&1 != 0, mask&2 != 0, mask&4 != 0
		// The last case is the one interruption between both volumes.
		want := newState == newHead || newState && !newHead && newNext
		candidate, err := Open(Options{Config: testkit.Config(), Root: w.main.root})
		if err == nil {
			got := testkit.Must(candidate.main.latest(context.Background()))
			if !bytes.Equal(got, state[0]) || !bytes.Equal(read(t, w, installation.Marker), candidate.main.mark(got)) {
				t.Errorf("combination %03b left an unfinished marker", mask)
			}
			candidate.Close()
		} else if !strings.Contains(err.Error(), "guard mismatch") {
			t.Fatal(err)
		} else {
			for i, file := range files {
				if !bytes.Equal(read(t, w, file), state[i]) {
					t.Errorf("combination %03b modified the evidence", mask)
				}
			}
		}
		if (err == nil) != want {
			t.Errorf("state %v, marker %v, next %v: started=%v, want %v", newState, newHead, newNext, err == nil, want)
		}
	}
}

// Run the writer in a disposable process. Exit without cleanup at a precisely
// selected persistence boundary, never interrupting another process.
func TestWriterInterruption(t *testing.T) {
	if point := os.Getenv("KUO_TEST_INTERRUPT"); point != "" && len(os.Args) > 1 && os.Args[1] == "-test.run=^TestWriterInterruption$" {
		log := testkit.NewLog(config.SampleLog)
		// In the child, cwd is the parent's isolated empty test directory.
		root := testkit.Must(os.Getwd())
		testkit.Must(custody.CreateHybrid(testkit.Config().Deployment, root, "atlas", log.Key))
		w := open(t, root)
		w.main.persist = func(path string, data []byte) error {
			if point == "before" {
				os.Exit(86)
			}
			if err := durable.Write(path, data); err != nil {
				return err
			}
			if strings.HasSuffix(path, point) {
				os.Exit(86)
			}
			return nil
		}
		testkit.Post(w, log.First())
		t.Fatal("writer missed interruption point")
	}
	for _, point := range []string{"before", "next", "latest", "head"} {
		t.Run(point, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, testkit.Must(os.Executable()), "-test.run=^TestWriterInterruption$")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "KUO_TEST_INTERRUPT="+point)
			var exit *exec.ExitError
			if !errors.As(cmd.Run(), &exit) || exit.ExitCode() != 86 {
				t.Fatal("child did not reach persistence boundary")
			}
			// No interruption may require an operator. Before the state is
			// replaced the previous one remains, afterwards the new one does.
			if err := Match(testkit.Config().Deployment, root); err != nil {
				t.Fatal("interrupted installation rejected", err)
			}
			w := open(t, root)
			checkpoint := testkit.Must(w.main.latest(ctx))
			if (len(checkpoint) == 0) != (point == "before" || point == "next") {
				t.Fatal("wrong state after restart")
			}
			if !bytes.Equal(read(t, w, installation.Marker), w.main.mark(checkpoint)) {
				t.Fatal("marker left unfinished")
			}
		})
	}
}

func TestCommitCancellation(t *testing.T) {
	d := testkit.Config().Deployment
	log, root := testkit.NewLog(d.Log), t.TempDir()
	testkit.Must(custody.Create(d, root, "atlas", log.Key))
	w := open(t, root)
	if testkit.Post(w, log.First()).Code != 200 {
		t.Fatal("initial write")
	}
	s := w.main
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(s.update(ctx, func([]byte) ([]byte, error) { t.Fatal("cancelled work ran"); return nil, nil }), context.Canceled) {
		t.Fatal("expected cancelled operation")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	writes := 0
	s.persist = func(path string, data []byte) error {
		writes++
		cancel()
		return durable.Write(path, data)
	}
	if err := s.update(ctx, func(b []byte) ([]byte, error) { return b, nil }); err != nil || writes != 3 || s.health() != ready {
		t.Fatal("cancelled between durable writes", err)
	}
}

func TestRestoreRequiresLocalSignatures(t *testing.T) {
	w, _ := running(t)
	w.Close()
	raw := read(t, w, installation.State)
	// A partial export containing the log and only the classical cosignature
	// must not be used to restart a hybrid installation, even with matching digest.
	partial := raw[:bytes.LastIndex(raw, []byte("— "))]
	write(t, w.main.path(installation.State), partial)
	marker := sha256.Sum256(append(bytes.Clone(w.main.binding), partial...))
	write(t, w.main.path(installation.Marker), marker[:])
	if err := Match(testkit.Config().Deployment, w.main.root); err != nil {
		t.Fatal("the marker of the test does not match", err)
	}
	if _, err := Open(Options{Config: testkit.Config(), Root: w.main.root}); err == nil {
		t.Fatal("incomplete restore accepted")
	}
}

func TestIndependentRecoveryCheckpoint(t *testing.T) {
	w, log := running(t)
	archive := filepath.Join(t.TempDir(), "independent")
	state, marker := w.main.path(installation.State), w.main.path(installation.Marker)
	old, guard := read(t, w, installation.State), read(t, w, installation.Marker)
	h := rfc6962.DefaultHasher
	leaf := h.HashLeaf([]byte("next"))
	next := log.Checkpoint(2, h.HashChildren(make([]byte, 32), leaf))
	if r := testkit.Post(w, testkit.Submission(1, [][]byte{leaf}, next)); r.Code != 200 {
		t.Fatal(r.Code)
	}
	current := read(t, w, installation.State)
	w.Close()
	check := func(want bool) {
		t.Helper()
		candidate, err := Open(Options{Config: testkit.Config(), Root: w.main.root, Recovery: archive})
		if err == nil {
			candidate.Close()
		}
		if (err == nil) != want {
			t.Fatalf("restore=%v, expected %v, error %v", err == nil, want, err)
		}
	}
	check(false)
	write(t, archive, []byte(next))
	check(false)
	write(t, archive, old)
	check(false)
	write(t, archive, current)
	check(true)
	// A matched pair of old volumes passes the local digest alone.
	write(t, state, old)
	write(t, marker, guard)
	if err := Match(testkit.Config().Deployment, w.main.root); err != nil {
		t.Fatal(err)
	}
	check(false)
	if !bytes.Equal(read(t, w, installation.State), old) {
		t.Fatal("restore modified evidence")
	}
}

func TestLastSignatureSurvivesRestart(t *testing.T) {
	w, _ := running(t)
	at := w.main.signedAt.Load()
	w.Close()
	metrics := testkit.Get(open(t, w.main.root), "/metrics").Body.String()
	if at == 0 || !strings.Contains(metrics, "kuorun_last_success_seconds "+fmt.Sprint(at)+"\n") || !strings.Contains(metrics, "kuorun_checkpoint_size 1\n") {
		t.Fatal("restart lost the last cosignature time")
	}
}
