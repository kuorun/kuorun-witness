package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// tools is the directory with the published programs of other projects.
// scripts/interop.sh builds them and runs these tests.
func tools(t *testing.T) string {
	dir := os.Getenv("KUO_INTEROP")
	if dir == "" {
		t.Skip("run scripts/interop.sh")
	}
	return dir
}

// execute runs a program that has to finish within a time.
func execute(limit time.Duration, env []string, stdin, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env, cmd.Stdin = append([]string{"PATH=" + os.Getenv("PATH")}, env...), strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s", filepath.Base(program), err, stderr.String())
	}
	return strings.TrimSpace(string(out)), err
}

// member is a witness in its own process.
type member struct {
	name, root, addr string
	keys             []string
	cmd              *exec.Cmd
}

// council installs three witnesses of a log, two of them hybrid, with the
// same commands that an operator uses.
type council struct {
	t       *testing.T
	env     []string
	origin  string
	logKey  string
	members []*member
}

func newCouncil(t *testing.T, logKey string) *council {
	origin, _, _ := strings.Cut(logKey, "+")
	c := &council{t: t, origin: origin, logKey: logKey, env: []string{"KUO_TEST_COMMAND=1", "KUO_LOG_ORIGIN=" + origin}}
	for _, name := range []string{"atlas", "boreal", "campus"} {
		m := &member{name: name, root: t.TempDir(), addr: freeAddress(t)}
		if name == "boreal" {
			m.keys = []string{c.kuorun("init", m.root, name, logKey)}
		} else {
			m.keys = testkit.Keys(t, c.kuorun("init-hybrid", m.root, name, logKey))
		}
		c.members = append(c.members, m)
		c.start(m)
	}
	t.Cleanup(func() {
		for _, m := range c.members {
			c.stop(m)
		}
	})
	return c
}

func (c *council) kuorun(args ...string) string {
	c.t.Helper()
	out, err := execute(time.Minute, c.env, "", testkit.Must(os.Executable()), args...)
	if err != nil {
		c.t.Fatal(err)
	}
	return out
}

func (c *council) start(m *member) {
	c.t.Helper()
	m.cmd = start(c.t, append(c.env, "LISTEN="+m.addr, "KUO_RPM=100000", "KUO_PUBLIC_RPM=100000", "KUO_PUBLIC_MAIN=1", "KUO_READS=1"), "serve", m.root)
	testkit.Eventually(c.t, m.name, func() bool {
		code, _ := get(http.DefaultClient, "http://"+m.addr+"/readyz")
		return code == 204
	})
}

func (c *council) stop(m *member) {
	if m.cmd != nil {
		m.cmd.Process.Kill()
		m.cmd.Wait()
		m.cmd = nil
	}
}

// sizes returns the tree that each running witness publishes, after checking
// its cosignature with every key that it has.
func (c *council) sizes() map[string]uint64 {
	c.t.Helper()
	sizes := map[string]uint64{}
	d := testkit.Must(config.NewDeployment(config.Staging, c.origin))
	for _, m := range c.members {
		if m.cmd == nil {
			continue
		}
		code, checkpoint := get(http.DefaultClient, fmt.Sprintf("http://%s/%x/checkpoint", m.addr, sha256.Sum256([]byte(c.origin))))
		if code == 404 {
			continue
		}
		if err := testkit.Must(policy.Pinned(d, c.logKey, m.keys)).Verify(d, []byte(checkpoint)); code != 200 || err != nil {
			c.t.Fatal(m.name, code, err)
		}
		sizes[m.name] = testkit.Must(strconv.ParseUint(strings.Split(checkpoint, "\n")[1], 10, 64))
	}
	return sizes
}

// refused checks that every witness received a tree that does not extend its
// own, and that it kept the tree it had.
func (c *council) refused(before map[string]uint64) {
	c.t.Helper()
	for _, m := range c.members {
		if _, metrics := get(http.DefaultClient, "http://"+m.addr+"/metrics"); !strings.Contains(metrics, `kuorun_requests_total{code="422"}`) {
			c.t.Fatal(m.name, "received no second history")
		}
	}
	if after := c.sizes(); fmt.Sprint(after) != fmt.Sprint(before) {
		c.t.Fatal("a second history changed a witness", before, after)
	}
}

// policyFile writes a policy in the format that Tessera and Sigsum share. They
// differ in how they write a key.
func (c *council) policyFile(log string, key func(m *member) string) string {
	c.t.Helper()
	text := log
	for _, m := range c.members {
		text += fmt.Sprintf("witness %s %s http://%s\n", m.name, key(m), m.addr)
	}
	return c.file("policy", text+"group council 2 atlas boreal campus\nquorum council\n")
}

func (c *council) file(name, text string) string {
	c.t.Helper()
	path := filepath.Join(c.t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		c.t.Fatal(err)
	}
	return path
}

// TestTessera makes a log with the program that Tessera publishes and lets it
// ask for cosignatures on its own.
func TestTessera(t *testing.T) {
	program := filepath.Join(tools(t), "posix-oneshot")
	private, public, err := note.GenerateKey(nil, "tessera.example/log")
	if err != nil {
		t.Fatal(err)
	}
	c := newCouncil(t, public)
	trust := c.policyFile("log "+public+"\n", func(m *member) string { return m.keys[0] })
	organizations := map[string][]string{}
	for _, m := range c.members {
		organizations[m.name] = m.keys
	}
	client := c.file("client.json", string(testkit.Must(json.Marshal(policy.Policy{
		Stage: config.Staging, Log: public, Threshold: 2, Organizations: organizations,
	}))))

	// add appends entries and waits until the log publishes a checkpoint with
	// the quorum. The program does not end without one.
	add := func(limit time.Duration, storage string, entries ...string) error {
		dir := t.TempDir()
		for i, entry := range entries {
			if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), []byte(entry), 0600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := execute(limit, []string{"LOG_PRIVATE_KEY=" + private}, "", program,
			"--storage_dir="+storage, "--entries="+dir+"/*", "--witness_policy_file="+trust, "--witness_timeout=2s")
		return err
	}
	storage := t.TempDir()
	published := func() uint64 {
		path := filepath.Join(storage, "checkpoint")
		if out := c.kuorun("verify", client, path); out != "quorum verified" {
			t.Fatal(out)
		}
		return testkit.Must(strconv.ParseUint(strings.Split(string(testkit.Must(os.ReadFile(path))), "\n")[1], 10, 64))
	}

	total := uint64(0)
	for round := range 4 {
		entries := make([]string, 1+round*3)
		for i := range entries {
			entries[i] = fmt.Sprintf("entry %d of round %d", i, round)
		}
		if err := add(time.Minute, storage, entries...); err != nil {
			t.Fatal(err)
		}
		total += uint64(len(entries))
		if size := published(); size != total {
			t.Fatalf("published %d of %d entries", size, total)
		}
	}

	// Two of three are enough.
	c.stop(c.members[0])
	if err := add(time.Minute, storage, "without atlas"); err != nil {
		t.Fatal(err)
	}
	total++
	if size := published(); size != total {
		t.Fatalf("published %d of %d entries", size, total)
	}

	// One is not, and the log keeps publishing the last tree with a quorum.
	c.stop(c.members[1])
	if err := add(5*time.Second, storage, "without a quorum"); err == nil {
		t.Fatal("published without a quorum")
	}
	if size := published(); size != total {
		t.Fatalf("published %d with one witness, expected %d", size, total)
	}

	// They return with an older tree and need a consistency proof from it.
	c.start(c.members[0])
	c.start(c.members[1])
	if err := add(time.Minute, storage, "all of them"); err != nil {
		t.Fatal(err)
	}
	total += 2
	if size := published(); size != total {
		t.Fatalf("published %d of %d entries", size, total)
	}
	testkit.Eventually(t, "every witness", func() bool {
		sizes := c.sizes()
		return sizes["atlas"]+sizes["boreal"]+sizes["campus"] >= 2*total
	})

	// The same key with another history, shorter and then longer.
	before, another := c.sizes(), t.TempDir()
	for _, size := range []int{3, 40} {
		entries := make([]string, size)
		for i := range entries {
			entries[i] = fmt.Sprintf("another entry %d", i)
		}
		if err := add(5*time.Second, another, entries...); err == nil {
			t.Fatal("a second history got a quorum")
		}
	}
	c.refused(before)
	if err := add(time.Minute, storage, "the first history goes on"); err != nil {
		t.Fatal(err)
	}
	if size := published(); size != total+1 {
		t.Fatalf("published %d of %d entries", size, total+1)
	}
	t.Logf("%d entries cosigned, %v", total+1, c.sizes())
}

// TestSigsum runs the log server that Sigsum publishes, and submits and
// verifies with its own tools.
func TestSigsum(t *testing.T) {
	dir := tools(t)
	sigsum := func(limit time.Duration, stdin, program string, args ...string) (string, error) {
		return execute(limit, nil, stdin, filepath.Join(dir, program), args...)
	}
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	work := t.TempDir()
	logKey, submitKey := filepath.Join(work, "log"), filepath.Join(work, "submit")
	for _, key := range []string{logKey, submitKey} {
		must(sigsum(time.Minute, "", "sigsum-key", "generate", "-o", key))
	}
	c := newCouncil(t, must(sigsum(time.Minute, "", "sigsum-key", "to-vkey", "-k", logKey+".pub")))
	addr := freeAddress(t)
	trust := c.policyFile("log "+must(sigsum(time.Minute, "", "sigsum-key", "to-hex", "-k", logKey+".pub"))+" http://"+addr+"\n",
		func(m *member) string {
			raw := testkit.Must(installation.KeyBytes(m.keys[0]))
			return fmt.Sprintf("%x", raw)
		})

	// serve starts the log with an empty tree in memory.
	var log *exec.Cmd
	stop := func() {
		if log != nil {
			log.Process.Kill()
			log.Wait()
			log = nil
		}
	}
	defer stop()
	serve := func() {
		sth := filepath.Join(t.TempDir(), "sth")
		if err := os.WriteFile(sth+".startup", []byte("startup=empty\n"), 0600); err != nil {
			t.Fatal(err)
		}
		log = exec.Command(filepath.Join(dir, "sigsum-log-primary"), "--key-file="+logKey, "--policy-file="+trust, "--interval=1s", "--timeout=2s",
			"--log-level=error", "--backend=ephemeral", "--sth-file="+sth, "--external-endpoint="+addr, "--internal-endpoint="+freeAddress(t))
		if err := log.Start(); err != nil {
			t.Fatal(err)
		}
		testkit.Eventually(t, "the Sigsum log", func() bool {
			code, _ := get(http.DefaultClient, "http://"+addr+"/get-tree-head")
			return code == 200
		})
	}
	submit := func(limit time.Duration, message string) (string, error) {
		return sigsum(limit+5*time.Second, message, "sigsum-submit", "--diagnostics=error", "--timeout="+limit.String(), "-k", submitKey, "-p", trust)
	}
	verify := func(message, proof string) error {
		_, err := sigsum(time.Minute, message, "sigsum-verify", "-k", submitKey+".pub", "-p", trust, c.file("proof", proof+"\n"))
		return err
	}

	serve()
	for i := range 4 {
		message := fmt.Sprintf("message %d", i)
		proof := must(submit(time.Minute, message))
		if err := verify(message, proof); err != nil {
			t.Fatal(err)
		}
		if verify(message+" changed", proof) == nil {
			t.Fatal("a proof was valid for another message")
		}
	}

	// Two of three are enough and one is not.
	c.stop(c.members[2])
	if err := verify("without campus", must(submit(time.Minute, "without campus"))); err != nil {
		t.Fatal(err)
	}
	c.stop(c.members[1])
	if _, err := submit(6*time.Second, "without a quorum"); err == nil {
		t.Fatal("submitted without a quorum")
	}
	c.start(c.members[1])
	c.start(c.members[2])
	if err := verify("all of them", must(submit(time.Minute, "all of them"))); err != nil {
		t.Fatal(err)
	}
	const total = 7
	testkit.Eventually(t, "every witness", func() bool {
		sizes := c.sizes()
		return sizes["atlas"] == total && sizes["boreal"] == total && sizes["campus"] == total
	})

	// A log that lost its tree and starts again with the same key.
	before := c.sizes()
	stop()
	serve()
	for i := range total + 2 {
		if _, err := submit(2*time.Second, fmt.Sprintf("second history %d", i)); err == nil {
			t.Fatal("a second history got a quorum")
		}
	}
	c.refused(before)
	t.Logf("%d messages cosigned, %v", total, c.sizes())
}
