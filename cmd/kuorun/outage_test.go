package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// The place of the outside counter disappears for longer than a witness signs
// without it. A real process with the real times takes about eight minutes.
func TestLongOutageOfTheCounter(t *testing.T) {
	if os.Getenv("KUO_SOAK") != "1" {
		t.Skip("set KUO_SOAK=1")
	}
	const limit = 5 * time.Minute
	log, root := testkit.NewLog(config.SampleLog), t.TempDir()
	keys := testkit.Keys(t, testkit.Must(custody.CreateHybrid(testkit.Config().Deployment, root, "atlas", log.Key)))
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Mkdir(elsewhere, 0700); err != nil {
		t.Fatal(err)
	}
	addr := freeAddress(t)
	c := &client{
		Client: http.Client{Timeout: 5 * time.Second}, Log: log, addr: addr, tree: testonly.New(rfc6962.DefaultHasher),
		trust: policy.Policy{Log: log.Key, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}},
	}
	c.tree.AppendData([]byte("first"))
	settings := []string{"LISTEN=" + addr, "KUO_RPM=100000", "KUO_PUBLIC_RPM=100000", "KUO_PUBLIC_MAIN=1", "KUO_COUNTER=" + elsewhere}
	cmd := start(t, settings, "serve", root)
	metrics := func() string { _, body := get(&c.Client, "http://"+addr+"/metrics"); return body }
	testkit.Eventually(t, "server start", func() bool { return strings.Contains(metrics(), "kuorun_ready 1\n") })

	// send submits a larger tree each time and reports whether it was signed.
	send := func() bool {
		t.Helper()
		code, err := c.send()
		if err != nil && code != 503 {
			t.Fatal(err)
		}
		if code == 200 {
			c.tree.AppendData([]byte(time.Now().String()))
		}
		return code == 200
	}
	if err := os.Rename(elsewhere, elsewhere+".away"); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if !send() {
		t.Fatal("did not sign")
	}
	last, middle := time.Now(), ""
	for time.Since(began) < limit+40*time.Second {
		time.Sleep(time.Second)
		if send() {
			last = time.Now()
		}
		if middle == "" && time.Since(began) > 90*time.Second {
			middle = t.TempDir()
			// Between two submissions nothing is being written.
			if err := os.CopyFS(middle, os.DirFS(root)); err != nil {
				t.Fatal(err)
			}
		}
	}
	signed := last.Sub(began)
	if signed > limit+time.Second || signed < limit-5*time.Second {
		t.Fatal("signed without the counter for", signed)
	}
	if m := metrics(); !strings.Contains(m, `kuorun_fault{kind="counter"} 1`) || !strings.Contains(m, "kuorun_ready 0\n") {
		t.Fatal(m)
	}
	stopped := c.signed

	if err := os.Rename(elsewhere+".away", elsewhere); err != nil {
		t.Fatal(err)
	}
	back := time.Now()
	for !send() {
		if time.Since(back) > 2*time.Minute {
			t.Fatal("did not sign again")
		}
		time.Sleep(time.Second)
	}
	resumed := time.Since(back)
	if c.signed < stopped {
		t.Fatal("went back")
	}
	cmd.Process.Kill()
	cmd.Wait()

	// The copy made during the outage lacks what was signed after it.
	old := start(t, settings, "serve", middle)
	if err := old.Wait(); err == nil {
		t.Fatal("ended without an error")
	}
	// The last volumes continue.
	start(t, settings, "serve", root)
	testkit.Eventually(t, "restart", func() bool { return strings.Contains(metrics(), "kuorun_ready 1\n") })
	if !send() {
		t.Fatal("did not continue after a restart")
	}
	t.Logf("signed for %s without the counter, signed again %s after it came back, %d signatures verified", signed.Round(time.Second), resumed.Round(time.Second), c.accepted)
}
