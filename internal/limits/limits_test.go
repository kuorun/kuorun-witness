package limits

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/testkit"
)

func hash(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }

// status is the reply to a client token. An admitted request keeps its slot.
func status(q *Quota, authorization string) int {
	_, code := q.admit(authorization)
	return code
}

func TestLimitsFile(t *testing.T) {
	d := testkit.Config().Deployment
	f := File{Stage: d.Stage, Node: "test-node", Probe: strings.Repeat("a", 64)}
	p := &f.Policy
	p.Origin = d.Log
	p.Revision = "ffabbd21-f7aa-4ffa-9f4b-ee1f42136420"
	p.Ed = base64.StdEncoding.EncodeToString(make([]byte, 32))
	p.Slots, p.RPM, p.PerClient = 3, 80, 20
	// The checksum is written out here because other programs compute it too.
	p.Checksum = hash(strings.Join([]string{"kuorun-limits-v2", d.Stage, p.Revision, f.Node, d.Log, p.Ed, "", "3", "80", "20", ""}, "|"))
	raw := string(testkit.Must(json.Marshal(f)))
	q := &Quota{cfg: testkit.Config(), total: window{limit: 100}}
	got, err := q.apply([]byte(raw))
	if err != nil || got[f.Probe] != 1 || q.total.limit != 80 {
		t.Fatal(err)
	}
	root := t.TempDir()
	testkit.Must(custody.Create(d, root, f.Node, testkit.NewLog(d.Log).Key))
	if q.MatchInstallation(root) == nil {
		t.Fatal("wrong key accepted")
	}
	for _, bad := range []string{
		raw + "{}",
		strings.Replace(raw, "{", "{\"extra\":1,", 1),
		strings.Replace(raw, d.Stage, "other", 1),
		strings.Replace(raw, p.Ed, "x", 1),
		strings.Replace(raw, p.Checksum, strings.Repeat("a", 64), 1),
		strings.Replace(raw, "80,", "90,", 1),
		strings.Replace(raw, f.Probe, "", 1),
	} {
		if bad == raw {
			t.Fatal("the case changes nothing")
		}
		if _, err := q.apply([]byte(bad)); err == nil {
			t.Fatalf("invalid configuration accepted %s", bad)
		}
	}
	q.cfg.RPM, q.total.limit = "79", 79
	if _, err := q.apply([]byte(raw)); err == nil {
		t.Fatal("over budget")
	}
}

func TestHostname(t *testing.T) {
	f := File{Stage: config.Staging}
	f.Policy.Origin = "test.org/log"
	f.Policy.Ed = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if got := f.Hostname(); got != "w-43c91fbe65a37628ea455329ee653108.staging.witness.kuo.run" {
		t.Fatal(got)
	}
	f.Stage = config.Production
	if got := f.Hostname(); strings.Contains(got, "43c91fbe65a37628ea455329ee653108") || !strings.HasSuffix(got, ".witness.kuo.run") {
		t.Fatal(got)
	}
}

func TestQuota(t *testing.T) {
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	path := filepath.Join(t.TempDir(), "clients")
	if err := os.WriteFile(path, fmt.Appendf(nil, `{"%s":1,"%s":2}`, hash(first), hash(second)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := testkit.Config()
	cfg.RPM, cfg.Clients = "3", path
	q := testkit.Must(Load(cfg))
	if status(q, "") != 401 || status(q, "Bearer "+first) != 0 || status(q, "Bearer "+first) != 429 || status(q, "Bearer "+second) != 0 {
		t.Fatal("client isolation")
	}
	cfg.RPM = "2"
	if _, err := Load(cfg); err == nil {
		t.Fatal("oversold")
	}
	for authorization, want := range map[string]bool{
		"Bearer " + first: true, "Bearer " + strings.Repeat("c", 64): false, "Bearer " + hash(first): false, first: false, "": false,
	} {
		r := httptest.NewRequest(http.MethodPost, "/add-checkpoint", nil)
		r.Header.Set("Authorization", authorization)
		if q.Known(r) != want {
			t.Error("known client", authorization, want)
		}
	}
	cfg.Clients = ""
	q = testkit.Must(Load(cfg))
	for i, want := range []int{0, 0, 429} {
		if got := status(q, ""); got != want {
			t.Fatal("node quota", i, got)
		}
	}
	if q.total.used(time.Now().Add(time.Minute)) != 0 {
		t.Fatal("expiry")
	}
}

func TestAdmissionEstimate(t *testing.T) {
	q := testkit.Must(Load(testkit.Config()))
	now := time.Now()
	if q.estimate(now) != 0 {
		t.Fatal("unobserved")
	}
	q.Observe(now, time.Millisecond)
	if q.estimate(now) != defaultRPM {
		t.Fatal("operator limit")
	}
	q.Observe(now, time.Second)
	q.Observe(now, time.Millisecond)
	if q.estimate(now) != 60 || q.estimate(now.Add(120*time.Second)) != 0 {
		t.Fatal("slow storage or stale estimate")
	}
	for _, c := range []struct{ logs, want int }{{0, 60}, {1, 60}, {3, 180}, {4000, 240}} {
		q.Logs = func() int { return c.logs }
		if got := q.estimate(now); got != c.want {
			t.Fatal("logs updated at the same time", c.logs, got)
		}
	}
	for i := range 3 {
		q.Observe(now.Add(time.Duration(i+1)*time.Second), 500*time.Millisecond)
	}
	later := now.Add(3 * time.Second)
	if got := q.estimate(later); got != 240 {
		t.Fatal("slow updates are a quarter", got)
	}
	q.Observe(later.Add(time.Second), 500*time.Millisecond)
	if got := q.estimate(later.Add(time.Second)); got != 480 {
		t.Fatal("one slow update closed the witness", got)
	}
}

func TestClientShare(t *testing.T) {
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	q := &Quota{total: window{limit: 100}, clients: map[string]*window{hash(first): {limit: 50}, hash(second): {limit: 50}}}
	q.SetShare(2)
	var held []*window
	for range 2 {
		client, code := q.admit("Bearer " + first)
		if code != 0 {
			t.Fatal(code)
		}
		held = append(held, client)
	}
	if code := status(q, "Bearer "+first); code != 503 || q.total.used(time.Now()) != 2 {
		t.Fatal("one client took every slot", code)
	}
	client, code := q.admit("Bearer " + second)
	if code != 0 {
		t.Fatal("second client blocked", code)
	}
	q.done(client)
	q.done(held[0])
	if code := status(q, "Bearer "+first); code != 0 {
		t.Fatal("released slot unavailable", code)
	}
}

// A witness that follows lists starts before it has any reservation, and takes
// its totals from the first file that arrives.
func TestFirstFile(t *testing.T) {
	cfg, dir := testkit.Config(), t.TempDir()
	cfg.Clients = Path(dir)
	if _, err := Load(cfg); err == nil {
		t.Fatal("started without its limits")
	}
	cfg.PublicMain = true
	q := testkit.Must(Load(cfg))
	if q.HasClients() || q.Changed() {
		t.Fatal("limits that do not exist")
	}
	big := func(r *Reservations) {
		r.Policy.RPM, r.Policy.PerClient = 2000, 700
		f := File{Stage: cfg.Stage, Node: r.Node, Policy: r.Policy, Clients: []Client{{ID: firstClient, RPM: 700}}}
		r.Policy.Checksum = f.checksum()
	}
	export := reservations(t, big, Allocation{ID: firstClient, RPM: 700})
	if changed := testkit.Must(Sync(cfg.Deployment, export, dir)); !changed || !q.Changed() {
		t.Fatal("the new file was not seen")
	}
	if err := q.Reload(nil); err != nil || q.Changed() || !q.HasClients() {
		t.Fatal("the new file was not applied", err)
	}
	if q.total.limit != 2000 || q.public.total.limit != 2000 || q.public.refreshes.limit != 1000 {
		t.Fatal("totals", q.total.limit, q.public.total.limit)
	}
	// What the operator sets by hand is a ceiling for the file.
	cfg.RPM, cfg.PublicRPM = "1000", "50"
	if _, err := Load(cfg); err == nil {
		t.Fatal("more than KUO_RPM")
	}
	cfg.RPM = "3000"
	if set := testkit.Must(Load(cfg)); set.total.limit != 2000 || set.public.total.limit != 50 {
		t.Fatal("KUO_PUBLIC_RPM was ignored")
	}
	if err := os.Remove(cfg.Clients); err != nil {
		t.Fatal(err)
	}
	if q.Changed() || q.Reload(nil) == nil || !q.HasClients() {
		t.Fatal("the clients went away with their file")
	}
}

func TestReloadKeepsCurrentMinute(t *testing.T) {
	cfg := testkit.Config()
	cfg.RPM, cfg.Clients = "10", filepath.Join(t.TempDir(), "clients")
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	save := func(clients map[string]int) {
		t.Helper()
		if err := durable.Write(cfg.Clients, testkit.Must(json.Marshal(clients))); err != nil {
			t.Fatal(err)
		}
	}
	save(map[string]int{hash(first): 2})
	q := testkit.Must(Load(cfg))
	client, code := q.admit("Bearer " + first)
	if code != 0 {
		t.Fatal(code)
	}
	save(map[string]int{hash(first): 3, hash(second): 1})
	if err := q.Reload(nil); err != nil {
		t.Fatal(err)
	}
	q.done(client)
	for i, want := range []int{0, 0, 429} {
		if code := status(q, "Bearer "+first); code != want {
			t.Fatalf("request %d returned %d", i, code)
		}
	}
	if code := status(q, "Bearer "+second); code != 0 {
		t.Fatal("new reservation not applied", code)
	}
	save(map[string]int{hash(second): 100})
	if q.Reload(nil) == nil {
		t.Fatal("invalid limits applied")
	}
	if code := status(q, "Bearer "+first); code != 429 {
		t.Fatal("invalid reload changed running limits", code)
	}
	save(map[string]int{hash(second): 1})
	if q.Reload(func(*Quota) error { return errors.New("wrong witness") }) == nil {
		t.Fatal("foreign limits applied")
	}
	if code := status(q, "Bearer "+first); code != 429 {
		t.Fatal("refused reload changed running limits", code)
	}
}
