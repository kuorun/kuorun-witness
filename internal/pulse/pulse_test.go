package pulse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

const sample = "kuorun_ready 1\nkuorun_last_success_seconds 1000\nkuorun_admission_rpm 60\nkuorun_used_rpm 6\n" +
	"kuorun_inflight 2\nkuorun_inflight_limit 16\nkuorun_busy_total 0\n"

func TestSummary(t *testing.T) {
	report := testkit.Must(summarize(sample, time.Unix(1119, 0)))
	for name, want := range map[string]string{
		"X-Kuo-Status": "active", "X-Kuo-Limit": "60", "X-Kuo-Age": "119", "X-Kuo-Used": "6",
		"X-Kuo-Inflight": "2", "X-Kuo-Concurrency": "16", "X-Kuo-Busy": "0", "X-Kuo-Config": "", "X-Kuo-Fault": "",
	} {
		if got := report.Get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	for _, c := range []struct {
		status  string
		now     int64
		metrics string
	}{
		{"idle", 1120, sample},
		{"idle", 999, sample},
		{"idle", 1010, strings.Replace(sample, "admission_rpm 60", "admission_rpm 0", 1)},
		{"maintenance", 1010, sample + "kuorun_maintenance 1\n"},
		{"unavailable", 1010, strings.Replace(sample, "ready 1", "ready 0", 1)},
	} {
		report := testkit.Must(summarize(c.metrics, time.Unix(c.now, 0)))
		if report.Get("X-Kuo-Status") != c.status || report.Get("X-Kuo-Limit") != "" {
			t.Errorf("at %d the report was %v, want %s without capacity", c.now, report, c.status)
		}
	}
	for _, bad := range []string{"", "invalid", strings.Replace(sample, "kuorun_inflight 2\n", "", 1)} {
		if _, err := summarize(bad, time.Unix(1010, 0)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	revision := strings.Repeat("a", 64)
	report = testkit.Must(summarize(sample+"kuorun_config_info{sha256=\""+revision+"\"} 1\nkuorun_fault{kind=\"storage\"} 0\n"+
		"kuorun_fault{kind=\"custody\"} 1\nkuorun_clock_behind_seconds 9\nkuorun_conflict_evidence 3\nkuorun_build_info{version=\"1.2.3\"} 1\n", time.Unix(1010, 0)))
	if report.Get("X-Kuo-Config") != revision || report.Get("X-Kuo-Fault") != "custody" || report.Get("X-Kuo-Conflicts") != "3" || report.Get("X-Kuo-Version") != "1.2.3" {
		t.Error("details", report)
	}
	report = testkit.Must(summarize(sample+"kuorun_clock_behind_seconds 9\n", time.Unix(1010, 0)))
	if report.Get("X-Kuo-Fault") != "clock" {
		t.Error("clock", report)
	}
	report = testkit.Must(summarize(sample+"kuorun_fault{kind=\"counter\"} 1\n", time.Unix(1010, 0)))
	if report.Get("X-Kuo-Fault") != "counter" {
		t.Error("counter", report)
	}
	for metric, want := range map[string]string{"": "", "kuorun_counter_behind_seconds 0\n": "0", "kuorun_counter_behind_seconds 42\n": "42"} {
		if got := testkit.Must(summarize(sample+metric, time.Unix(1010, 0))).Get("X-Kuo-Counter"); got != want {
			t.Errorf("the outside counter is %q, want %q", got, want)
		}
	}
	report = testkit.Must(summarize(sample+"kuorun_logs 12\nkuorun_logs_closed 1\nkuorun_start_time_seconds 900\n"+
		"kuorun_signing_seconds_bucket{le=\"0.002\"} 3\nkuorun_signing_seconds_bucket{le=\"0.5\"} 40\nkuorun_signing_seconds_bucket{le=\"+Inf\"} 41\n", time.Unix(1010, 0)))
	if report.Get("X-Kuo-Logs") != "12" || report.Get("X-Kuo-Logs-Closed") != "1" || report.Get("X-Kuo-Signing") != "900;3,40,41" {
		t.Error("logs and signing time", report)
	}
	for public, want := range map[string]string{"0": "6", "20": "26", "90": "80"} {
		report = testkit.Must(summarize(sample+"kuorun_limit_rpm 80\nkuorun_public_used_rpm "+public+"\n", time.Unix(1010, 0)))
		if got := report.Get("X-Kuo-Used"); got != want {
			t.Errorf("with %s submissions without a token the load was %s, want %s", public, got, want)
		}
	}
}

func TestConsole(t *testing.T) {
	for _, c := range []struct{ stage, address, want string }{
		{config.Staging, "", ""},
		{config.Staging, "http://127.0.0.1:3090", "http://127.0.0.1:3090"},
		{config.Staging, "https://app-staging.kuo.run", "https://app-staging.kuo.run"},
		{config.Staging, "https://app-staging.kuo.run/account", "https://app-staging.kuo.run"},
		{config.Production, "https://app.kuo.run", "https://app.kuo.run"},
		{config.Production, "", ""},
		{config.Production, "https://app-staging.kuo.run", ""},
		{config.Staging, "https://app.kuo.run", ""},
		{config.Staging, "http://app-staging.kuo.run", ""},
		{config.Staging, "https://app-staging.kuo.run.example.org", ""},
		{config.Staging, "https://app-staging.kuo.run:8443", ""},
		{config.Production, "http://127.0.0.1:3090", ""},
		{config.Staging, "http://127.0.0.1.example.org", ""},
		{config.Staging, "http://user@127.0.0.2", ""},
	} {
		got, err := Console(c.stage, c.address)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s %q gave %q, %v", c.stage, c.address, got, err)
		}
	}
}

// Report a real witness to a local console, then its outage.
func TestSend(t *testing.T) {
	cfg, root := testkit.Config(), t.TempDir()
	log := testkit.NewLog(cfg.Log)
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", log.Key))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	defer w.Close()
	if testkit.Post(w, log.First()).Code != 200 {
		t.Fatal("initial write")
	}
	local := httptest.NewServer(w)
	defer local.Close()
	cfg.Listen = local.Listener.Addr().String()

	credential := strings.Repeat("c", 64)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(credential+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	reply := http.StatusNoContent
	var received []http.Header
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/pulse" || r.Header.Get("Authorization") != "Bearer "+credential {
			t.Error("unexpected request", r.Method, r.URL)
		}
		received = append(received, r.Header)
		if reply == http.StatusFound {
			w.Header().Set("Location", "/api/pulse")
		}
		w.WriteHeader(reply)
	}))
	defer console.Close()
	send := func(token string) error { return Send(context.Background(), cfg, console.URL, token) }

	if err := send(path); err != nil {
		t.Fatal(err)
	}
	if len(received) != 1 || received[0].Get("X-Kuo-Status") != "active" || received[0].Get("X-Kuo-Limit") == "" {
		t.Fatal("report", received)
	}
	start, buckets, found := strings.Cut(received[0].Get("X-Kuo-Signing"), ";")
	if counts := strings.Split(buckets, ","); !found || !digits(start) || len(counts) != 13 || counts[12] != "1" {
		t.Fatal("signing time", received[0])
	}
	if received[0].Get("X-Kuo-Logs") != "1" || received[0].Get("X-Kuo-Logs-Closed") != "0" {
		t.Fatal("logs", received[0])
	}
	// A redirect must not carry the token anywhere else.
	reply = http.StatusFound
	if send(path) == nil || len(received) != 2 {
		t.Fatal("redirect", len(received))
	}
	reply = http.StatusNoContent
	local.Close()
	if err := send(path); err == nil || len(received) != 3 {
		t.Fatal("outage not reported", err)
	}
	if got := received[2]; got.Get("X-Kuo-Status") != "unavailable" || got.Get("X-Kuo-Used") != "" {
		t.Fatal("outage", got)
	}
	bad := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(bad, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if send(bad) == nil || send(bad+".missing") == nil || len(received) != 3 {
		t.Fatal("invalid token")
	}
}

func TestReservations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(strings.Repeat("d", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	status := http.StatusOK
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/limits" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("d", 64) {
			t.Error("unexpected request", r.Method, r.URL)
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
		if status == http.StatusOK {
			w.Write([]byte("{}"))
		}
	}))
	defer console.Close()
	ask := func() ([]byte, error) { return Reservations(context.Background(), console.URL, path) }
	if export, err := ask(); err != nil || string(export) != "{}" {
		t.Fatal(string(export), err)
	}
	status = http.StatusNoContent
	if export, err := ask(); err != nil || export != nil {
		t.Fatal("a witness without an offer", err)
	}
	for _, status = range []int{http.StatusFound, http.StatusUnauthorized, http.StatusInternalServerError} {
		if _, err := ask(); err == nil {
			t.Error("accepted", status)
		}
	}
}
