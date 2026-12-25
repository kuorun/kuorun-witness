package witness

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
)

// files returns every file of the two volumes.
func files(t *testing.T, root string) map[string]string {
	t.Helper()
	found := map[string]string{}
	for _, volume := range []string{"state", "guard"} {
		err := filepath.WalkDir(filepath.Join(root, volume), func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			found[strings.TrimPrefix(path, root)] = string(testkit.Must(os.ReadFile(path)))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return found
}

func TestRejoinKMS(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote, root := testkit.NewLog(d.Log), testkit.NewKMS(t), t.TempDir()
	keys := testkit.Must(custody.CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client))
	serve := func(body string, want int) {
		t.Helper()
		w, err := Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if code := testkit.Post(w, body).Code; code != want {
			t.Fatal("got", code, "want", want)
		}
	}
	serve(log.First(), 200)
	before := files(t, root)

	refuse := func(name string, d config.Deployment, witness, logKey string, pins []byte, reason string) {
		t.Helper()
		_, err := RejoinKMS(d, root, witness, logKey, pins, remote.Client)
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
	refuse("host that already has the keys", d, "atlas", log.Key, remote.Pins, "keys already exist")
	if err := os.RemoveAll(filepath.Join(root, "keys")); err != nil {
		t.Fatal(err)
	}

	// Whatever does not belong to the marker leaves no trace.
	var pins custody.Pins
	if err := json.Unmarshal(remote.Pins, &pins); err != nil {
		t.Fatal(err)
	}
	production := pins
	production.Stage = config.Production
	const mismatch = "guard mismatch"
	refuse("pins of other keys", d, "atlas", log.Key, testkit.NewKMS(t).Pins, "inconsistent with pinned keys")
	refuse("another name", d, "boreal", log.Key, remote.Pins, mismatch)
	refuse("another key of the log", d, "atlas", testkit.NewLog(d.Log).Key, remote.Pins, mismatch)
	refuse("another log", d, "atlas", testkit.NewLog("example.org/other").Key, remote.Pins, "")
	refuse("pins of another stage", d, "atlas", log.Key, testkit.Must(json.Marshal(production)), "")
	other := config.Deployment{Stage: config.Production, Log: d.Log}
	refuse("another stage", other, "atlas", log.Key, testkit.Must(json.Marshal(production)), mismatch)
	if _, err := os.Lstat(filepath.Join(root, "keys")); !os.IsNotExist(err) {
		t.Fatal("wrote keys after a refusal", err)
	}
	if !maps.Equal(before, files(t, root)) {
		t.Fatal("changed the volumes")
	}

	// The spacing of the pins file does not matter. The empty directory may be
	// the one that a system prepares for the keys.
	var spaced bytes.Buffer
	if err := json.Indent(&spaced, remote.Pins, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "keys"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := RejoinKMS(d, root, "atlas", log.Key, append(spaced.Bytes(), '\n'), remote.Client); err != nil || got != keys {
		t.Fatal(got, err)
	}
	if !maps.Equal(before, files(t, root)) {
		t.Fatal("changed the volumes")
	}

	// The history continues, and a second tree of the same size is refused.
	serve(again(log, 9), 422)
	marker := testkit.Must(os.ReadFile(filepath.Join(root, installation.Marker)))
	serve(grown(log, 1), 200)

	// The old host may have stopped before it completed the last update.
	write(t, filepath.Join(root, installation.Marker), marker)
	if err := os.RemoveAll(filepath.Join(root, "keys")); err != nil {
		t.Fatal(err)
	}
	if _, err := RejoinKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client); err != nil {
		t.Fatal(err)
	}
	if status, err := Examine(d, root); err != nil || status.Size != 2 || !status.Interrupted {
		t.Fatal(status, err)
	}
	serve(log.First(), 409)
	if status, err := Examine(d, root); err != nil || status.Size != 2 || status.Interrupted {
		t.Fatal(status, err)
	}
}

func TestRejoinBeforeTheFirstSignature(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote, root := testkit.NewLog(d.Log), testkit.NewKMS(t), t.TempDir()
	testkit.Must(custody.CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client))
	if err := os.RemoveAll(filepath.Join(root, "keys")); err != nil {
		t.Fatal(err)
	}
	if _, err := RejoinKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client); err != nil {
		t.Fatal(err)
	}
	w := testkit.Must(Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client}))
	defer w.Close()
	if code := testkit.Post(w, log.First()).Code; code != 200 {
		t.Fatal(code)
	}
}

// A new host is not a way around the rules of a restored volume.
func TestRejoinNeedsBothVolumes(t *testing.T) {
	d := testkit.Config().Deployment
	log, remote := testkit.NewLog(d.Log), testkit.NewKMS(t)
	for name, c := range map[string]struct {
		lose   func(root string, old map[string]string) error
		reason string
	}{
		"blank state": {func(root string, _ map[string]string) error {
			return os.RemoveAll(filepath.Join(root, "state"))
		}, "missing latest"},
		"empty state": {func(root string, _ map[string]string) error {
			return os.WriteFile(filepath.Join(root, installation.State), nil, 0600)
		}, "guard mismatch"},
		"blank guard": {func(root string, _ map[string]string) error {
			return os.RemoveAll(filepath.Join(root, "guard"))
		}, "the guard volume is blank"},
		"both blank": {func(root string, _ map[string]string) error {
			return os.RemoveAll(root)
		}, "the guard volume is blank"},
		"restored state": {func(root string, old map[string]string) error {
			return os.WriteFile(filepath.Join(root, installation.State), []byte(old["/"+installation.State]), 0600)
		}, "guard mismatch"},
		"restored guard": {func(root string, old map[string]string) error {
			for name, data := range old {
				if strings.HasPrefix(name, "/guard/") {
					if err := os.WriteFile(root+name, []byte(data), 0600); err != nil {
						return err
					}
				}
			}
			return nil
		}, "guard mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "node")
			testkit.Must(custody.CreateKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client))
			w := testkit.Must(Open(Options{Config: testkit.Config(), Root: root, KMS: remote.Client}))
			if code := testkit.Post(w, log.First()).Code; code != 200 {
				t.Fatal(code)
			}
			old := files(t, root)
			if code := testkit.Post(w, grown(log, 1)).Code; code != 200 {
				t.Fatal(code)
			}
			if err := os.RemoveAll(filepath.Join(root, "keys")); err != nil {
				t.Fatal(err)
			}
			if _, err := RejoinKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client); err == nil || err.Error() != "the witness is running" {
				t.Fatal("second writer", err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := c.lose(root, old); err != nil {
				t.Fatal(err)
			}
			if _, err := RejoinKMS(d, root, "atlas", log.Key, remote.Pins, remote.Client); err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(root, "keys")); !os.IsNotExist(err) {
				t.Fatal("wrote keys after a refusal", err)
			}
		})
	}
}
