package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"kuo.run/witness/internal/testkit"
)

// stop ends a process as a supervisor does and checks that it ends well.
func stop(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	late := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	defer late.Stop()
	if err := cmd.Wait(); err != nil {
		t.Fatal("exit status", err)
	}
}

// get returns the status and the body of an address, or zero without answer.
func get(client *http.Client, url string) (int, string) {
	reply, err := client.Get(url)
	if err != nil {
		return 0, ""
	}
	defer reply.Body.Close()
	body, _ := io.ReadAll(reply.Body)
	return reply.StatusCode, string(body)
}

// A witness with a public certificate, as a load balancer sees it.
func TestPublicListener(t *testing.T) {
	clean(t)
	t.Chdir(t.TempDir())
	output(t, "init-hybrid", "node", "atlas", output(t, "log"))
	root, certificates := testkit.Must(filepath.Abs("node")), testkit.Must(filepath.Abs("certificates"))
	testkit.Certificates(t, certificates)
	var bodies []string
	if err := json.Unmarshal([]byte(output(t, "fixture")), &bodies); err != nil {
		t.Fatal(err)
	}
	addr, monitor, dir := freeAddress(t), freeAddress(t), filepath.Join(certificates, "node")
	settings := []string{"LISTEN=" + addr, "KUO_MONITOR_LISTEN=" + monitor, "KUO_TLS=" + dir}
	for _, setting := range settings {
		name, value, _ := strings.Cut(setting, "=")
		t.Setenv(name, value)
	}
	process := start(t, settings, "serve", root)
	defer process.Process.Kill()
	testkit.Eventually(t, "server start", func() bool { return run([]string{"probe", "readyz"}, io.Discard, io.Discard) == nil })

	client := func() *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12},
		}}
	}()
	reply, err := client.Post("https://"+addr+"/add-checkpoint", "text/plain", strings.NewReader(bodies[0]))
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != 200 {
		t.Fatal(reply.Status)
	}
	for path, want := range map[string]int{"/readyz": 204, "/livez": 404, "/metrics": 404} {
		if code, _ := get(client, "https://"+addr+path); code != want {
			t.Errorf("%s returned %d, want %d", path, code, want)
		}
	}
	if code, _ := get(client, "http://"+addr+"/readyz"); code == 204 {
		t.Error("answered without TLS")
	}

	// The certificate changes with a signal, and the monitor shows its expiry.
	expiry := func() string {
		_, text := get(client, "http://"+monitor+"/metrics")
		for line := range strings.Lines(text) {
			if value, ok := strings.CutPrefix(line, "kuorun_tls_expiry_seconds "); ok {
				return strings.TrimSpace(value)
			}
		}
		return ""
	}
	serial := func() string {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	first := serial()
	if expiry() == "" {
		t.Fatal("no expiry")
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		if err := os.Rename(filepath.Join(certificates, "edge", name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := process.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	testkit.Eventually(t, "renewal", func() bool { return serial() != first })
	stop(t, process)
}

func TestGatewayHasNoCertificate(t *testing.T) {
	clean(t)
	for _, name := range []string{"KUO_TLS", "KUO_MTLS"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, t.TempDir())
			err := run([]string{"gateway", "10.0.0.8:8443", t.TempDir()}, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "without KUO_TLS or KUO_MTLS") {
				t.Fatal(err)
			}
		})
	}
}

// The two services together: the heartbeat signs and the witness follows it.
func TestHeartbeat(t *testing.T) {
	clean(t)
	t.Chdir(t.TempDir())
	output(t, "log")
	description := testkit.Must(json.Marshal(map[string]string{
		"Stage": "staging", "Log": "staging.kuo.run/log", "Start": time.Now().Add(-time.Hour).UTC().Truncate(time.Minute).Format(time.RFC3339),
		"KeyFile": testkit.Must(filepath.Abs("log.private")),
	}))
	addr, monitor := freeAddress(t), freeAddress(t)
	for name, data := range map[string][]byte{"log.json": description, "witnesses.json": []byte(`[{"name":"boreal","url":"http://` + addr + `"}]`)} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	output(t, "init-hybrid", "node", "boreal", output(t, "heartbeat-key", "log.json"))
	witness := start(t, []string{"LISTEN=" + addr}, "serve", testkit.Must(filepath.Abs("node")))
	defer witness.Process.Kill()
	client := &http.Client{Timeout: 5 * time.Second}
	testkit.Eventually(t, "server start", func() bool { code, _ := get(client, "http://"+addr+"/readyz"); return code == 204 })

	beat := start(t, []string{"KUO_MONITOR_LISTEN=" + monitor}, "heartbeat", testkit.Must(filepath.Abs("log.json")), testkit.Must(filepath.Abs("witnesses.json")))
	defer beat.Process.Kill()
	testkit.Eventually(t, "a checkpoint", func() bool {
		_, text := get(client, "http://"+monitor+"/metrics")
		return strings.Contains(text, `kuorun_heartbeat_accepted_total{witness="boreal"} 1`)
	})
	if code, _ := get(client, "http://"+monitor+"/readyz"); code != 204 {
		t.Error("not ready", code)
	}
	if text := output(t, "logs", "node"); !strings.Contains(text, "size 6") {
		t.Error(text)
	}
	stop(t, beat)
	stop(t, witness)
}
