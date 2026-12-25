package witness

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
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
	covered := func() bool { return w.outside.since.Load() == 0 }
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

// The place outside only matters when the witness starts.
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
	w.outside.since.Add(-90)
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
