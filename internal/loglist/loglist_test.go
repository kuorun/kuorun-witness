package loglist

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	cos "github.com/transparency-dev/formats/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/testkit"
)

func TestParse(t *testing.T) {
	first, second := testkit.NewLog("example.org/one"), testkit.NewLog("example.org/two")
	_, postQuantum, err := cos.GenerateMLDSAKey("example.org/three")
	if err != nil {
		t.Fatal(err)
	}
	list := "# Any comment\n\n  logs/v0  \n\n# First\nvkey " + first.Key + "\nqpd 86400\ncontact https://example.org/contact\n" +
		"vkey " + second.Key + "\norigin Something else\nqpd 24\ncontact someone (at) example.org\n" +
		"vkey " + postQuantum + "\nqpd 1\ncontact ops\n" +
		"vkey example.org/four+00000000+/w==\nqpd 1\ncontact a key of the future\n"
	logs, skipped, err := Parse([]byte(list))
	if err != nil || skipped != 1 || len(logs) != 3 {
		t.Fatal(logs, skipped, err)
	}
	if logs[0] != (Log{first.Key, "example.org/one", 86400, "https://example.org/contact"}) ||
		logs[1] != (Log{second.Key, "Something else", 24, "someone (at) example.org"}) || logs[2].Origin != "example.org/three" {
		t.Fatal(logs)
	}
	for _, log := range logs {
		if again, err := ParseLog([]byte(log.String())); err != nil || again != log {
			t.Fatal("entry changed when stored", again, err)
		}
	}
	entry := func(lines ...string) string { return "logs/v0\n" + strings.Join(lines, "\n") + "\n" }
	key := "vkey " + first.Key
	for _, bad := range []string{
		"", "logs/v1\n", key + "\nqpd 1\ncontact a\n",
		entry(key), entry(key, "qpd 1"), entry(key, "contact a", "qpd 1"), entry(key, "qpd 1", "origin a", "contact a"),
		entry(key, "qpd 0", "contact a"), entry(key, "qpd 01", "contact a"), entry(key, "qpd +1", "contact a"),
		entry(key, "qpd 2147483648", "contact a"), entry(key, "qpd 1.5", "contact a"),
		entry(key, "qpd 1", "contact a", "unknown"), "<html></html>",
	} {
		if _, _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if logs, _, err := Parse([]byte("logs/v0\n")); err != nil || len(logs) != 0 {
		t.Fatal("a list may have no logs yet")
	}
}

func TestSources(t *testing.T) {
	for _, bad := range []string{"list", "http://example.org/list", "https://user:secret@example.org/list", "https://", "ftp://example.org/list", "https://example.org/a relative"} {
		if _, err := Sources(config.Staging, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := Sources(config.Production, "http://127.0.0.1/list"); err == nil {
		t.Error("plain HTTP in production")
	}
	log := testkit.NewLog("example.org/one")
	list := "logs/v0\nvkey " + log.Key + "\nqpd 24\ncontact a\n"
	reply, reads := http.StatusOK, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/list", http.StatusFound)
			return
		}
		w.Header().Set("ETag", `"one"`)
		if reply == http.StatusOK && r.Header.Get("If-None-Match") == `"one"` {
			reply = http.StatusNotModified
		}
		w.WriteHeader(reply)
		if reply == http.StatusOK {
			w.Write([]byte(list))
		}
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(file, []byte(list), 0600); err != nil {
		t.Fatal(err)
	}
	sources := testkit.Must(Sources(config.Staging, " "+server.URL+"/list  "+file+" "+server.URL+"/moved"))
	ctx := context.Background()
	remote, local, moved := sources[0], sources[1], sources[2]
	if remote.Refresh(ctx) != nil || local.Refresh(ctx) != nil || len(remote.Logs) != 1 || len(local.Logs) != 1 {
		t.Fatal("list not read")
	}
	if moved.Refresh(ctx) == nil {
		t.Fatal("followed a redirect")
	}
	first := remote.Read
	if remote.Refresh(ctx) != nil || reply != http.StatusNotModified || len(remote.Logs) != 1 || !remote.Read.After(first) {
		t.Fatal("unchanged list")
	}
	// A failure keeps what was known and the time when it was read.
	last := remote.Read
	reply = http.StatusBadGateway
	if remote.Refresh(ctx) == nil || len(remote.Logs) != 1 || remote.Read != last {
		t.Fatal("failure not reported")
	}
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if local.Refresh(ctx) == nil || len(local.Logs) != 1 {
		t.Fatal("empty file accepted")
	}
}

func TestReadAgain(t *testing.T) {
	for header, want := range map[string]time.Duration{
		"":                                   readEvery,
		"no-store":                           readEvery,
		"private, max-age=60":                time.Minute,
		"max-age=0":                          readAtMost,
		"public,max-age=300,must-revalidate": 5 * time.Minute,
		"max-age=999999999":                  readEvery,
		"max-age=99999999999999999999":       readEvery,
		"s-maxage=60":                        readEvery,
	} {
		if got := every(header); got != want {
			t.Errorf("%q: %v", header, got)
		}
	}
}

// Whoever controls a list cannot fill the memory of the witness with it.
func TestListLimits(t *testing.T) {
	entry := "vkey a\nqpd 1\ncontact a\n"
	full := header + "\n" + strings.Repeat(entry, maxEntries)
	if logs, skipped, err := Parse([]byte(full)); err != nil || len(logs) != 0 || skipped != maxEntries {
		t.Fatal(len(logs), skipped, err)
	}
	line := strings.Repeat("a", maxLine-len("contact "))
	if _, _, err := Parse([]byte(header + "\nvkey a\nqpd 1\ncontact " + line + "\n")); err != nil {
		t.Fatal("longest line", err)
	}
	for name, bad := range map[string]string{
		"one more log":    full + entry,
		"long line":       header + "\nvkey a\nqpd 1\ncontact a" + line + "\n",
		"long comment":    header + "\n#" + strings.Repeat("a", maxLine) + "\n",
		"long first line": strings.Repeat("a", maxLine+1) + "\n" + header + "\n",
		"long last line":  header + "\n" + entry + strings.Repeat("a", maxLine+1),
	} {
		if _, _, err := Parse([]byte(bad)); err == nil {
			t.Error("accepted", name)
		}
	}
	empty := append([]byte(header), bytes.Repeat([]byte("\n"), maxSize)...)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, _, err := Parse(empty); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 1<<20 {
		t.Fatal("memory in proportion to the lines", used)
	}
}
