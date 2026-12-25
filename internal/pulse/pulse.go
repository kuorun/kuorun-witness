// Package pulse reports the aggregate status of a witness to the Kuorun
// console and asks it for the reservations. The report has no client names,
// checkpoints or host details, and the witness keeps signing when the console
// does not answer.
package pulse

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kuo.run/witness/internal/config"
)

// A signature older than this does not prove current capacity.
const recent = 120 * time.Second

// consoles are the only destinations of the operator's token. In staging it can
// also be a console on this host.
var consoles = map[string]string{
	config.Staging:    "https://app-staging.kuo.run",
	config.Production: "https://app.kuo.run",
}

var token = regexp.MustCompile("^[a-f0-9]{64}$")

// Console validates the destination, normally the value of KUO_PORTAL.
func Console(stage, address string) (string, error) {
	if address == "" {
		return "", errors.New("set KUO_PORTAL to the address of the console")
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", errors.New("KUO_PORTAL is not a valid address")
	}
	console := u.Scheme + "://" + u.Host
	local := stage == config.Staging && u.Scheme == "http" && u.Hostname() == "127.0.0.1"
	if console != consoles[stage] && !local {
		return "", errors.New("unknown console, check KUO_PORTAL and KUO_STAGE")
	}
	return console, nil
}

// Send reads the metrics of the local witness once and delivers a report. A
// witness that does not answer is reported as unavailable, which withdraws its
// capacity, and is also an error for the caller.
func Send(ctx context.Context, cfg config.Config, console, tokenFile string) error {
	credential, err := readToken(tokenFile)
	if err != nil {
		return err
	}
	local, err := cfg.LocalURL()
	if err != nil {
		return err
	}
	report := collect(ctx, local+"/metrics")
	if err := deliver(ctx, console, credential, report); err != nil {
		return err
	}
	if report.Get(statusHeader) == "unavailable" {
		return errors.New("witness unavailable")
	}
	return nil
}

// Reservations returns the reservations that the console exports for a witness,
// or nil while it offers none.
func Reservations(ctx context.Context, console, tokenFile string) ([]byte, error) {
	credential, err := readToken(tokenFile)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, console+"/api/limits", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+credential)
	reply, err := client(10 * time.Second).Do(req)
	if err != nil {
		return nil, errors.New("console unreachable")
	}
	defer reply.Body.Close()
	switch reply.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
		return io.ReadAll(io.LimitReader(reply.Body, 1<<20))
	}
	return nil, errors.New("reservations refused: " + reply.Status)
}

func readToken(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	credential := strings.TrimSpace(string(raw))
	if !token.MatchString(credential) {
		return "", errors.New("invalid token")
	}
	return credential, nil
}

// client never follows a redirect and ignores proxy variables, so that a token
// only reaches the address that was validated.
func client(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func collect(ctx context.Context, metrics string) http.Header {
	unavailable := http.Header{statusHeader: {"unavailable"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metrics, nil)
	if err != nil {
		return unavailable
	}
	reply, err := client(3 * time.Second).Do(req)
	if err != nil {
		return unavailable
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(io.LimitReader(reply.Body, 1<<20))
	if err != nil || reply.StatusCode != http.StatusOK {
		return unavailable
	}
	report, err := summarize(string(body), time.Now())
	if err != nil {
		return unavailable
	}
	return report
}

func deliver(ctx context.Context, console, credential string, report http.Header) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, console+"/api/pulse", nil)
	if err != nil {
		return err
	}
	req.Header = report.Clone()
	req.Header.Set("Authorization", "Bearer "+credential)
	reply, err := client(5 * time.Second).Do(req)
	if err != nil {
		return errors.New("console unreachable")
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent {
		return errors.New("report rejected: " + reply.Status)
	}
	return nil
}

const statusHeader = "X-Kuo-Status"

var (
	configLine  = regexp.MustCompile(`(?m)^kuorun_config_info\{sha256="([a-f0-9]{64})"\} 1$`)
	faultLine   = regexp.MustCompile(`(?m)^kuorun_fault\{kind="(storage|custody|clock|counter|integrity)"\} 1$`)
	bucketLine  = regexp.MustCompile(`(?m)^kuorun_signing_seconds_bucket\{le="[0-9.+Inf]+"\} ([0-9]+)$`)
	versionLine = regexp.MustCompile(`(?m)^kuorun_build_info\{version="([a-zA-Z0-9.+()_-]{1,48})"\} 1$`)
)

// summarize turns the metrics of a witness into report headers.
func summarize(metrics string, now time.Time) (http.Header, error) {
	values := map[string]string{}
	for line := range strings.Lines(metrics) {
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if name, found := strings.CutPrefix(name, "kuorun_"); ok && found && digits(value) {
			if _, repeated := values[name]; !repeated {
				values[name] = value
			}
		}
	}
	number := func(name string) int64 {
		n, err := strconv.ParseInt(values[name], 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	age := now.Unix() - number("last_success_seconds")
	status := "idle"
	switch {
	case values["maintenance"] == "1":
		status = "maintenance"
	case values["ready"] != "1":
		status = "unavailable"
	case values["last_success_seconds"] != "" && age >= 0 && age < int64(recent.Seconds()) && number("admission_rpm") > 0:
		status = "active"
	}
	report := http.Header{}
	report.Set(statusHeader, status)
	for header, name := range map[string]string{
		"X-Kuo-Used":        "used_rpm",
		"X-Kuo-Inflight":    "inflight",
		"X-Kuo-Concurrency": "inflight_limit",
		"X-Kuo-Busy":        "busy_total",
	} {
		if values[name] == "" {
			return nil, errors.New("missing operational metrics")
		}
		report.Set(header, values[name])
	}
	// Submissions without a token take part of the same machine. Together they
	// never report more than the capacity that was contracted.
	if public := number("public_used_rpm"); public > 0 {
		used := number("used_rpm")
		report.Set("X-Kuo-Used", strconv.FormatInt(max(used, min(used+public, number("limit_rpm"))), 10))
	}
	if status == "active" {
		report.Set("X-Kuo-Limit", values["admission_rpm"])
		report.Set("X-Kuo-Age", strconv.FormatInt(age, 10))
	}
	if m := configLine.FindStringSubmatch(metrics); m != nil {
		report.Set("X-Kuo-Config", m[1])
	}
	if m := faultLine.FindStringSubmatch(metrics); m != nil {
		report.Set("X-Kuo-Fault", m[1])
	} else if number("clock_behind_seconds") > 0 {
		report.Set("X-Kuo-Fault", "clock")
	}
	if conflicts := values["conflict_evidence"]; conflicts != "" {
		report.Set("X-Kuo-Conflicts", conflicts)
	}
	if behind := values["counter_behind_seconds"]; behind != "" {
		report.Set("X-Kuo-Counter", behind)
	}
	if logs := values["logs"]; logs != "" {
		report.Set("X-Kuo-Logs", logs)
		report.Set("X-Kuo-Logs-Closed", values["logs_closed"])
	}
	// The console adds up the differences between two reports, so it needs the
	// start of the process to know when the counters began again.
	if start, buckets := values["start_time_seconds"], bucketLine.FindAllStringSubmatch(metrics, -1); start != "" && len(buckets) > 0 {
		counts := make([]string, len(buckets))
		for i, m := range buckets {
			counts[i] = m[1]
		}
		report.Set("X-Kuo-Signing", start+";"+strings.Join(counts, ","))
	}
	if m := versionLine.FindStringSubmatch(metrics); m != nil {
		report.Set("X-Kuo-Version", m[1])
	}
	return report, nil
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
