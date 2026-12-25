package main

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// The test binary becomes the real command when this variable is set.
func TestMain(m *testing.M) {
	if os.Getenv("KUO_TEST_COMMAND") == "1" {
		if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// start runs the command in its own process with a clean environment.
func start(t *testing.T, env []string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(testkit.Must(os.Executable()), args...)
	cmd.Dir = t.TempDir()
	cmd.Env = append([]string{"KUO_TEST_COMMAND=1", "PATH=" + os.Getenv("PATH")}, env...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// A test that fails halfway does not leave it running.
	t.Cleanup(func() { cmd.Process.Kill() })
	return cmd
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// client submits one growing log over HTTP and only believes what it can verify.
type client struct {
	http.Client
	*testkit.Log
	addr            string
	tree            *testonly.Tree
	trust           policy.Policy
	known, signed   uint64 // Size the witness reported, and largest signed.
	accepted, ahead int
}

// send submits the current tree. The status is zero when the process died
// before the whole reply.
func (c *client) send() (int, error) {
	checkpoint := c.Checkpoint(c.tree.Size(), c.tree.Hash())
	var proof [][]byte
	if c.known > 0 {
		proof = testkit.Must(c.tree.ConsistencyProof(c.known, c.tree.Size()))
	}
	res, err := c.Post("http://"+c.addr+"/add-checkpoint", "text/plain", strings.NewReader(testkit.Submission(c.known, proof, checkpoint)))
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return 0, nil
	}
	switch res.StatusCode {
	case 200:
		if err := c.trust.Verify(config.Deployment{Stage: config.Staging, Log: c.Origin}, []byte(checkpoint+string(data))); err != nil {
			return 0, fmt.Errorf("unverifiable signature: %w", err)
		}
		c.known, c.signed = c.tree.Size(), c.tree.Size()
		c.accepted++
	case 409:
		var size uint64
		if _, err := fmt.Sscanf(string(data), "%d\n", &size); err != nil {
			return 0, err
		}
		if size < c.signed || size > c.tree.Size() {
			return 0, fmt.Errorf("%s went back to %d after signing %d", c.Origin, size, c.signed)
		}
		if size > c.signed {
			c.ahead++ // Stored, but killed before the reply.
		}
		c.known = size
	default:
		return res.StatusCode, fmt.Errorf("unexpected status %d", res.StatusCode)
	}
	return res.StatusCode, nil
}

// Kill a real server process at arbitrary moments while several logs grow at
// the same time. Every signature that a client received must still be covered by
// the state after the next start, and no log may need help to continue.
func TestKilledWriter(t *testing.T) {
	kills := 8
	if os.Getenv("KUO_SOAK") == "1" {
		kills = 250
	}
	main, root, list := testkit.NewLog(config.SampleLog), t.TempDir(), filepath.Join(t.TempDir(), "logs")
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(testkit.Config().Deployment, root, "atlas", main.Key)))
	logs := []*testkit.Log{main}
	for i := range 4 {
		logs = append(logs, testkit.NewLog(fmt.Sprintf("example.org/%d", i)))
	}
	if err := os.WriteFile(list, []byte(testkit.List(1_000_000, logs[1:]...)), 0600); err != nil {
		t.Fatal(err)
	}
	addr, outside := freeAddress(t), t.TempDir()
	clients := make([]*client, len(logs))
	for i, log := range logs {
		clients[i] = &client{
			Client: http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
			Log:    log, addr: addr, tree: testonly.New(rfc6962.DefaultHasher),
			trust: policy.Policy{Log: log.Key, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}},
		}
		clients[i].tree.AppendData([]byte("first"))
	}
	for i := range kills + 1 {
		cmd := start(t, []string{"LISTEN=" + addr, "KUO_RPM=100000", "KUO_PUBLIC_RPM=100000", "KUO_PUBLIC_MAIN=1", "KUO_LOG_LISTS=" + list, "KUO_COUNTER=" + outside}, "serve", root)
		testkit.Eventually(t, "server start", func() bool {
			code, metrics := get(&clients[0].Client, "http://"+addr+"/metrics")
			return code == 200 && strings.Contains(metrics, fmt.Sprintf("\nkuorun_logs %d\n", len(logs))) && strings.Contains(metrics, "kuorun_ready 1\n")
		})
		if i == kills {
			for _, c := range clients {
				for code := 0; code != 200; {
					var err error
					if code, err = c.send(); err != nil {
						t.Fatal(err)
					}
				}
			}
			cmd.Process.Kill()
			cmd.Wait()
			break
		}
		time.AfterFunc(time.Duration(rand.IntN(60_000))*time.Microsecond, func() { cmd.Process.Kill() })
		var wait sync.WaitGroup
		for _, c := range clients {
			wait.Go(func() {
				for {
					code, err := c.send()
					if err != nil {
						t.Error(err)
					}
					if code == 0 {
						return
					}
					if code == 200 {
						c.tree.AppendData([]byte(fmt.Sprint(c.tree.Size())))
					}
				}
			})
		}
		wait.Wait()
		var exit *exec.ExitError
		if err := cmd.Wait(); !errors.As(err, &exit) || exit.Exited() {
			t.Fatal("server ended on its own", err)
		}
		if t.Failed() {
			t.FailNow()
		}
	}
	accepted, ahead := 0, 0
	for _, c := range clients {
		if c.known != c.tree.Size() {
			t.Fatal("a log did not catch up", c.Origin)
		}
		accepted, ahead = accepted+c.accepted, ahead+c.ahead
	}
	t.Logf("%d kills, %d logs, %d signatures verified, %d updates stored without a reply", kills, len(clients), accepted, ahead)
}
