package doctor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

func TestDoctor(t *testing.T) {
	cfg, root := testkit.Config(), t.TempDir()
	log := testkit.NewLog(cfg.Log)
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", log.Key))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	defer w.Close()
	if testkit.Post(w, log.First()).Code != 200 {
		t.Fatal("initial write")
	}
	run := func(want bool, text string) {
		t.Helper()
		var out bytes.Buffer
		if Run(&out, cfg, root) != want || !strings.Contains(out.String(), text) {
			t.Fatalf("want %v and %q in\n%s", want, text, out.String())
		}
		if strings.Contains(out.String(), "PRIVATE") {
			t.Fatal("private material")
		}
	}
	state, private := filepath.Join(root, installation.State), filepath.Join(root, installation.Private)
	before := testkit.Must(os.ReadFile(state))
	run(true, "size 1, signed ")
	run(true, "share a volume")
	if err := os.Chmod(private, 0644); err != nil {
		t.Fatal(err)
	}
	run(false, "keys/private is open to other accounts")
	if err := os.Chmod(private, 0600); err != nil {
		t.Fatal(err)
	}
	if err := durable.Write(filepath.Join(root, installation.Marker), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	run(false, "guard mismatch")
	if !bytes.Equal(before, testkit.Must(os.ReadFile(state))) {
		t.Fatal("doctor changed the state")
	}
	if Run(io.Discard, cfg, t.TempDir()) {
		t.Fatal("empty installation accepted")
	}
}

func TestOutsideCounter(t *testing.T) {
	cfg, root := testkit.Config(), t.TempDir()
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", testkit.NewLog(cfg.Log).Key))
	run := func(want bool, text string) {
		t.Helper()
		var out bytes.Buffer
		if Run(&out, cfg, root) != want || !strings.Contains(out.String(), text) {
			t.Fatalf("want %v and %q in\n%s", want, text, out.String())
		}
	}
	run(true, "WARN  no outside counter")
	cfg.Counter = t.TempDir()
	run(true, "starts with the witness")
	run(true, "is on the volume of guard")
	testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root})).Close()
	run(true, "matches the guard, at 1")
	cfg.Counter = ""
	run(false, "set KUO_COUNTER")
	cfg.Counter = "s3://bucket"
	run(false, "needs the region")
}

// A witness without one of its keys must not pass the review, because it would
// not start.
func TestMissingKeys(t *testing.T) {
	cfg, log := testkit.Config(), testkit.NewLog(testkit.Config().Log)
	review := func(root string) (bool, string) {
		var out bytes.Buffer
		return Run(&out, cfg, root), out.String()
	}
	for _, name := range []string{installation.Private, installation.PrivateMLDSA, installation.PublicMLDSA} {
		root := t.TempDir()
		testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", log.Key))
		if ok, out := review(root); !ok || !strings.Contains(out, "keys can be read") {
			t.Fatal(out)
		}
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
		if ok, out := review(root); ok || !strings.Contains(out, "keys: ") {
			t.Fatalf("accepted without %s:\n%s", name, out)
		}
	}
	// The ML-DSA key of another witness.
	one, two := t.TempDir(), t.TempDir()
	testkit.Must(custody.CreateHybrid(cfg.Deployment, one, "atlas", log.Key))
	testkit.Must(custody.CreateHybrid(cfg.Deployment, two, "atlas", log.Key))
	if err := durable.Write(filepath.Join(one, installation.PrivateMLDSA), testkit.Must(os.ReadFile(filepath.Join(two, installation.PrivateMLDSA)))); err != nil {
		t.Fatal(err)
	}
	if ok, out := review(one); ok || !strings.Contains(out, "key mismatch") {
		t.Fatal(out)
	}
}

func TestCertificates(t *testing.T) {
	cfg, root, dir := testkit.Config(), t.TempDir(), t.TempDir()
	testkit.Certificates(t, dir)
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", testkit.NewLog(cfg.Log).Key))
	own := filepath.Join(dir, "node")
	private, public := cfg, cfg
	private.MTLS, public.TLS = own, own
	run := func(cfg config.Config, want bool, texts ...string) {
		t.Helper()
		var out bytes.Buffer
		if Run(&out, cfg, root) != want {
			t.Fatalf("want %v in\n%s", want, out.String())
		}
		for _, text := range texts {
			if !strings.Contains(out.String(), text) {
				t.Fatalf("missing %q in\n%s", text, out.String())
			}
		}
	}
	run(private, true, "transport certificate can be read", "transport certificate expires in ")
	run(public, true, "public certificate can be read", "public certificate expires in ")
	if err := os.Remove(filepath.Join(own, "peer-ca.pem")); err != nil {
		t.Fatal(err)
	}
	run(private, false, "transport certificate: ")
	run(public, true, "public certificate can be read")
	if err := os.Remove(filepath.Join(own, "key.pem")); err != nil {
		t.Fatal(err)
	}
	run(public, false, "public certificate: ")
}

func TestLists(t *testing.T) {
	cfg, root := testkit.Config(), t.TempDir()
	cfg.LogLists = filepath.Join(t.TempDir(), "logs")
	one, two := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	unsupported := &testkit.Log{Key: "example.org/three+00000000+/w=="}
	if err := os.WriteFile(cfg.LogLists, testkit.List(100, one, two, unsupported), 0600); err != nil {
		t.Fatal(err)
	}
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", testkit.NewLog(cfg.Log).Key))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Follow(ctx) }()
	testkit.Eventually(t, "the list", func() bool { return testkit.Post(w, one.First()).Code == 200 })
	testkit.Eventually(t, "the second log", func() bool { return testkit.Post(w, two.First()).Code == 200 })
	cancel()
	<-done
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	run := func(want bool, texts ...string) {
		t.Helper()
		var out bytes.Buffer
		if Run(&out, cfg, root) != want {
			t.Fatalf("want %v in\n%s", want, out.String())
		}
		for _, text := range texts {
			if !strings.Contains(out.String(), text) {
				t.Fatalf("missing %q in\n%s", text, out.String())
			}
		}
	}
	run(true, "state and marker match in 2 more logs", "has 2 logs", "1 entries of ")
	marker := filepath.Join(root, "guard", installation.Logs, fmt.Sprintf("%x", sha256.Sum256([]byte(two.Origin))), "head")
	if err := durable.Write(marker, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	run(false, `log "example.org/two": `, "state and marker match in 1 more logs")
	if err := os.Remove(cfg.LogLists); err != nil {
		t.Fatal(err)
	}
	run(false, "cannot be read")
}
