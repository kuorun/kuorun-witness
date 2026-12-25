package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// clean removes the settings of the developer's shell.
func clean(t *testing.T) {
	t.Setenv("LISTEN", "")
	for _, setting := range os.Environ() {
		if name, _, _ := strings.Cut(setting, "="); strings.HasPrefix(name, "KUO_") {
			t.Setenv(name, "")
		}
	}
}

func output(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out, io.Discard); err != nil {
		t.Fatalf("kuorun %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func TestUsage(t *testing.T) {
	clean(t)
	var out, stderr bytes.Buffer
	if err := run(nil, &out, &stderr); !errors.Is(err, errReported) || out.Len() != 0 || !strings.Contains(stderr.String(), "usage: kuorun COMMAND") {
		t.Fatal("no command", err)
	}
	text := output(t, "help")
	seen := map[string]bool{}
	for _, group := range commands() {
		for _, c := range group.commands {
			if seen[c.name] || c.summary == "" || !strings.Contains(text, "  "+c.usage()) {
				t.Error("undocumented or repeated command", c.name)
			}
			seen[c.name] = true
			want := "usage: kuorun " + c.usage() + "\n\n" + c.summary
			if output(t, "help", c.name) != want || output(t, c.name, "--help") != want {
				t.Error("help of", c.name)
			}
			if least, _ := c.arity(); least == 0 {
				continue
			}
			if err := run([]string{c.name}, io.Discard, io.Discard); err == nil || err.Error() != "usage: kuorun "+c.usage() {
				t.Error("missing arguments of", c.name, err)
			}
		}
	}
	for _, args := range [][]string{{"unknown"}, {"help", "unknown"}, {"version", "extra"}, {"probe", "metrics"}} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Error("accepted", args)
		}
	}
	t.Setenv("KUO_STAGE", "dev")
	if err := run([]string{"version"}, io.Discard, io.Discard); err == nil {
		t.Error("invalid stage accepted")
	}
}

// The quick start of the README, with a real process.
func TestQuickStart(t *testing.T) {
	clean(t)
	t.Chdir(t.TempDir())
	logKey := output(t, "log")
	if err := run([]string{"log"}, io.Discard, io.Discard); err == nil {
		t.Fatal("replaced the key of the sample log")
	}
	keys := testkit.Keys(t, output(t, "init-hybrid", "node", "atlas", logKey))
	root := testkit.Must(filepath.Abs("node"))
	var bodies []string
	if err := json.Unmarshal([]byte(output(t, "fixture")), &bodies); err != nil || len(bodies) != 2 {
		t.Fatal("fixture", err)
	}

	addr := freeAddress(t)
	t.Setenv("LISTEN", addr)
	server := start(t, []string{"LISTEN=" + addr}, "serve", root)
	defer server.Process.Kill()
	testkit.Eventually(t, "server start", func() bool { return run([]string{"probe", "readyz"}, io.Discard, io.Discard) == nil })
	var checkpoint string
	for _, body := range bodies {
		reply, err := http.Post("http://"+addr+"/add-checkpoint", "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		signatures, err := io.ReadAll(reply.Body)
		reply.Body.Close()
		if err != nil || reply.StatusCode != 200 {
			t.Fatal(reply.Status, err)
		}
		_, note, _ := strings.Cut(body, "\n\n")
		checkpoint = note + string(signatures)
	}
	p := policy.Policy{Stage: "staging", Log: logKey, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}}
	for name, data := range map[string][]byte{"policy.json": testkit.Must(json.Marshal(p)), "checkpoint": []byte(checkpoint)} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := output(t, "verify", "policy.json", "checkpoint"); got != "quorum verified" {
		t.Fatal(got)
	}

	output(t, "drain", root)
	if run([]string{"probe", "readyz"}, io.Discard, io.Discard) == nil {
		t.Fatal("ready during maintenance")
	}
	output(t, "resume", root)
	output(t, "probe", "readyz")
	if err := server.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("exit status", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not stop")
	}

	id := output(t, "observe-init", "policy.json", "seen", "checkpoint")
	if got := output(t, "audit-observations", "policy.json", "seen", id); got != "1 observations verified" {
		t.Fatal(got)
	}
	if output(t, "export-observation", "policy.json", "seen") != strings.TrimSuffix(checkpoint, "\n") {
		t.Fatal("exported another checkpoint")
	}
}

// A list adds a log to a running witness, and only the operator can end it.
func TestFollowedLogs(t *testing.T) {
	clean(t)
	t.Chdir(t.TempDir())
	keys := testkit.Keys(t, output(t, "init-hybrid", "node", "atlas", output(t, "log")))
	root := testkit.Must(filepath.Abs("node"))
	listed := testkit.NewLog("example.org/listed")
	list := testkit.Must(filepath.Abs("logs"))
	if err := os.WriteFile(list, testkit.List(100, listed), 0600); err != nil {
		t.Fatal(err)
	}
	addr := freeAddress(t)
	server := start(t, []string{"LISTEN=" + addr, "KUO_LOG_LISTS=" + list, "KUO_READS=1"}, "serve", root)
	defer server.Process.Kill()
	submit := func(body string) int {
		reply, err := http.Post("http://"+addr+"/add-checkpoint", "text/plain", strings.NewReader(body))
		if err != nil {
			return 0
		}
		reply.Body.Close()
		return reply.StatusCode
	}
	testkit.Eventually(t, "the log of the list", func() bool { return submit(listed.First()) == 200 })
	reply, err := http.Get(fmt.Sprintf("http://%s/%x/checkpoint", addr, sha256.Sum256([]byte(listed.Origin))))
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := io.ReadAll(reply.Body)
	reply.Body.Close()
	if err != nil || reply.StatusCode != 200 {
		t.Fatal("public checkpoint", reply.Status, err)
	}
	p := policy.Policy{Stage: "staging", Log: listed.Key, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}}
	if err := p.Verify(config.Deployment{Stage: config.Staging, Log: listed.Origin}, checkpoint); err != nil {
		t.Fatal(err)
	}

	if text := output(t, "logs", root); !strings.Contains(text, `"example.org/listed"  size 1, signed `) || strings.Count(text, "\n") != 1 {
		t.Fatal(text)
	}
	output(t, "unfollow", root, listed.Origin)
	if text := output(t, "logs", root); !strings.Contains(text, `"example.org/listed"  no longer followed`) {
		t.Fatal(text)
	}
	if submit(listed.First()) != 404 {
		t.Fatal("the running witness still follows the log")
	}
	if err := server.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := server.Wait(); err != nil {
		t.Fatal("exit status", err)
	}
}

// Samples never touch a production installation.
// The reservations of the console reach a witness without its operator.
func TestSyncLimits(t *testing.T) {
	clean(t)
	t.Chdir(t.TempDir())
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"profile":"kuorun-reservations-staging-v2","node":"atlas","allocations":[],"policy":{"checksum":"none"}}`))
	}))
	defer console.Close()
	if err := os.WriteFile("token", []byte(strings.Repeat("e", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUO_PORTAL", console.URL)
	try := func() string {
		if err := run([]string{"sync", "token", "limits"}, io.Discard, io.Discard); err != nil {
			return err.Error()
		}
		return ""
	}
	if got := try(); got != "set KUO_CLIENTS to limits/current/limits.json" {
		t.Fatal(got)
	}
	t.Setenv("KUO_CLIENTS", "limits/current/limits.json")
	if got := try(); got != "invalid reservations file" {
		t.Fatal(got)
	}
	t.Setenv("KUO_PORTAL", "https://example.org")
	if got := try(); !strings.HasPrefix(got, "unknown console") {
		t.Fatal(got)
	}
}

func TestSamplesAreStagingOnly(t *testing.T) {
	clean(t)
	t.Chdir(t.TempDir())
	t.Setenv("KUO_STAGE", "production")
	t.Setenv("KUO_LOG_ORIGIN", "releases.example.org/v1")
	for _, name := range []string{"log", "fixture"} {
		if err := run([]string{name}, io.Discard, io.Discard); err == nil {
			t.Error("accepted in production", name)
		}
	}
	if err := run([]string{"serve", t.TempDir()}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "KUO_CLIENTS") {
		t.Error("production without client limits", err)
	}
}
