package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/journal"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

const logName = "agents.example/support"

// The test binary becomes the real command when this variable is set.
func TestMain(m *testing.M) {
	if os.Getenv("KUO_TEST_COMMAND") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func command(env []string, in string, args ...string) *exec.Cmd {
	cmd := exec.Command(testkit.Must(os.Executable()), args...)
	cmd.Env = append([]string{"KUO_TEST_COMMAND=1", "PATH=" + os.Getenv("PATH")}, env...)
	cmd.Stdin = strings.NewReader(in)
	return cmd
}

func output(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, strings.NewReader(""), &out); err != nil {
		t.Fatalf("kuorun-journal %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener := testkit.Must(net.Listen("tcp", "127.0.0.1:0"))
	defer listener.Close()
	return listener.Addr().String()
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func ready(address string) bool {
	reply, err := http.Get("http://" + address + "/readyz")
	if err != nil {
		return false
	}
	reply.Body.Close()
	return reply.StatusCode == http.StatusNoContent
}

func metric(address, name string) string {
	reply, err := http.Get("http://" + address + "/metrics")
	if err != nil {
		return ""
	}
	defer reply.Body.Close()
	for line := range strings.Lines(string(testkit.Must(io.ReadAll(reply.Body)))) {
		if value, ok := strings.CutPrefix(line, name+" "); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// The steps of docs/journal.md, with real processes and a real witness.
func TestWholeWay(t *testing.T) {
	t.Setenv("KUO_STAGE", "")
	dir, address := filepath.Join(t.TempDir(), "journal"), freeAddress(t)
	key := output(t, "init", dir, logName)
	if output(t, "key", dir) != key {
		t.Fatal("another key")
	}
	cfg, root := testkit.Config(), t.TempDir()
	cfg.Log = logName
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", key)))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	defer w.Close()
	server := httptest.NewServer(w)
	defer server.Close()
	network := testkit.Must(json.Marshal(map[string]any{
		"Policy":    map[string]any{"Stage": "staging", "Log": key, "Threshold": 1, "QuorumPostQuantum": 1, "QuorumBoth": 1, "Organizations": map[string][]string{"atlas": keys}},
		"Witnesses": []map[string]string{{"name": "atlas", "url": server.URL}},
	}))
	write(t, filepath.Join(dir, "network.json"), network)
	settings := filepath.Join(dir, "journal.json")
	write(t, settings, bytes.Replace(testkit.Must(os.ReadFile(settings)), []byte(`"Interval": 60`), []byte(`"Interval": 1`), 1))

	env := []string{"KUO_JOURNAL_LISTEN=" + address, "KUO_JOURNAL_TOKEN=" + filepath.Join(dir, "token")}
	service := command(env, "", "serve", dir)
	var diagnostics bytes.Buffer
	service.Stderr = &diagnostics
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	defer service.Process.Kill()
	testkit.Eventually(t, "the journal", func() bool { return ready(address) })

	out, err := command(env, `{"tool":"refund","password":"hunter2"}`, "add").Output()
	if err != nil || !strings.HasPrefix(string(out), `{"index":0,`) {
		t.Fatal(string(out), err)
	}
	// The smallest server of tools: it only listens.
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete"}}` + "\n"
	if out, err := command(env, call, "mcp", "tools", "sh", "-c", "cat >/dev/null").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	testkit.Eventually(t, "the cosignatures", func() bool {
		return metric(address, "kuorun_journal_witnessed_records") == metric(address, "kuorun_journal_records")
	})

	proof, trust := filepath.Join(t.TempDir(), "action.tlog-proof"), filepath.Join(t.TempDir(), "network.json")
	write(t, trust, network)
	write(t, proof, []byte(output(t, "prove", dir, "0")))
	if text := output(t, "verify", trust, proof); !strings.Contains(text, "Record 0 of "+logName) || !strings.Contains(text, `"tool":"refund"`) || strings.Contains(text, "hunter2") {
		t.Fatal(text)
	}
	write(t, proof, []byte(output(t, "prove", dir, "1")))
	if text := output(t, "verify", trust, proof); !strings.Contains(text, `"method":"tools/call"`) {
		t.Fatal(text)
	}
	if text := output(t, "check", dir); !strings.Contains(text, " signed records are here as they were signed") {
		t.Fatal(text)
	}

	if err := service.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := service.Wait(); err != nil {
		t.Fatal(err, diagnostics.String())
	}
	// Without the journal, whoever asks before each action receives a refusal.
	var refused *exec.ExitError
	if _, err := command(env, `{}`, "add").Output(); !errors.As(err, &refused) || refused.ExitCode() != 2 || !strings.Contains(string(refused.Stderr), "not recorded") {
		t.Fatal(err)
	}
	if bytes.Contains(testkit.Must(os.ReadFile(testkit.Must(filepath.Glob(filepath.Join(dir, "records", "*")))[0])), []byte("hunter2")) {
		t.Fatal("a password was stored")
	}
}

// Kill the process at arbitrary moments while several programs write. Every
// record that somebody was told about must be there afterwards, with the same
// number and the same content.
func TestKilledJournal(t *testing.T) {
	kills := 6
	if os.Getenv("KUO_SOAK") == "1" {
		kills = 250
	}
	dir, address := filepath.Join(t.TempDir(), "journal"), freeAddress(t)
	testkit.Must(journal.Create(dir, config.Deployment{Stage: config.Staging, Log: logName}))
	settings := filepath.Join(dir, "journal.json")
	write(t, settings, bytes.Replace(testkit.Must(os.ReadFile(settings)), []byte(`"Interval": 60`), []byte(`"Interval": 1`), 1))
	env := []string{"KUO_JOURNAL_LISTEN=" + address}
	var mu sync.Mutex
	stored := map[uint64]journal.Receipt{}
	for i := range kills + 1 {
		service := command(env, "", "serve", dir)
		var diagnostics bytes.Buffer
		service.Stderr = &diagnostics
		if err := service.Start(); err != nil {
			t.Fatal(err)
		}
		up := time.Now()
		for !ready(address) {
			if time.Since(up) > 15*time.Second {
				t.Fatal("did not start", diagnostics.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if i == kills {
			// The last one signs everything before it ends.
			if err := service.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := service.Wait(); err != nil {
				t.Fatal(err, diagnostics.String())
			}
			break
		}
		time.AfterFunc(time.Duration(rand.IntN(1_500_000))*time.Microsecond, func() { service.Process.Kill() })
		var group sync.WaitGroup
		for writer := range 6 {
			group.Go(func() {
				c := testkit.Must(journal.Connect(address, filepath.Join(dir, "token")))
				for n := 0; ; n++ {
					r, err := c.Add(t.Context(), fmt.Appendf(nil, `{"round":%d,"writer":%d,"n":%d}`, i, writer, n))
					if err != nil {
						return
					}
					mu.Lock()
					if _, repeated := stored[r.Index]; repeated {
						t.Error("the same number twice", r.Index)
					}
					stored[r.Index] = r
					mu.Unlock()
				}
			})
		}
		group.Wait()
		service.Wait()
	}
	report := testkit.Must(journal.Check(dir, nil))
	if report.Intact != report.Signed || len(report.Damaged) != 0 || report.Signed < uint64(len(stored)) {
		t.Fatal(report, len(stored))
	}
	found := 0
	for _, path := range testkit.Must(filepath.Glob(filepath.Join(dir, "records", "2*"))) {
		for line := range strings.Lines(string(testkit.Must(os.ReadFile(path)))) {
			line = strings.TrimSuffix(line, "\n")
			var r journal.Receipt
			if err := json.Unmarshal([]byte(line), &struct{ Index *uint64 }{&r.Index}); err != nil {
				t.Fatal(err)
			}
			if told, ok := stored[r.Index]; ok {
				if told.Hash != base64.StdEncoding.EncodeToString(rfc6962.DefaultHasher.HashLeaf([]byte(line))) {
					t.Fatal("another content in", r.Index)
				}
				found++
			}
		}
	}
	if found != len(stored) {
		t.Fatalf("%d of %d records are lost", len(stored)-found, len(stored))
	}
	t.Logf("%d kills, %d records told, %d stored", kills, len(stored), report.Signed)
}

func TestArguments(t *testing.T) {
	text := output(t, "help")
	for _, name := range []string{"init", "key", "serve", "forget", "add", "mcp", "prove", "verify", "check", "version"} {
		if !strings.Contains(text, "\n  "+name) {
			t.Error("undocumented", name)
		}
	}
	for _, args := range [][]string{{}, {"unknown"}, {"init"}, {"init", "a"}, {"key"}, {"serve"}, {"add", "x"}, {"mcp", "x"}, {"prove", "a"}, {"prove", t.TempDir(), "x"}, {"verify", "a"}, {"check"}, {"forget", "a"}} {
		if run(args, strings.NewReader(""), io.Discard) == nil {
			t.Error("accepted", args)
		}
	}
	t.Setenv("KUO_JOURNAL_LISTEN", "0.0.0.0:8090")
	if err := run([]string{"serve", t.TempDir()}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Error("listens to other hosts", err)
	}
}
