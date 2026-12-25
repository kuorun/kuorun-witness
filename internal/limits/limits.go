// Package limits authenticates clients and bounds how many submissions a
// minute each of them, and all of them together, may make. Windows live in
// the memory of the single writer and do not depend on any other service.
package limits

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	ref "github.com/transparency-dev/witness/witness"

	"kuo.run/witness/internal/config"
)

const (
	defaultRPM = 1500
	maxRPM     = 100000
	maxClients = 1000

	// Durable updates of the last two minutes, one sample per second.
	sampleSeconds = 120
	// Logs that are updated at the same time without delaying each other.
	parallelLogs = 4
)

// Quota applies the limits of one process.
type Quota struct {
	cfg config.Config

	mu      sync.Mutex
	total   window
	file    *File
	clients map[string]*window // By SHA-256 of the client token.
	read    [sha256.Size]byte  // Checksum of the file in force.
	share   int                // Concurrent requests one client may hold.
	refused uint64
	samples [sampleSeconds]sample

	// Logs returns how many logs the witness follows. Without it there is one.
	Logs func() int

	public *Public // Nil when every submission needs a token or counts in total.
	guests int     // Active requests without a token.
}

// window is a sliding minute.
type window struct {
	limit    int
	active   int
	accepted []time.Time
}

type sample struct {
	second  int64
	slowest time.Duration
}

func (w *window) used(now time.Time) int {
	for len(w.accepted) > 0 && now.Sub(w.accepted[0]) >= time.Minute {
		w.accepted = w.accepted[1:]
	}
	return len(w.accepted)
}

// Load reads KUO_RPM and the client file. Without a file only the total
// applies. A witness that also admits submissions without a token can start
// before the first file exists, and then has no clients until it arrives.
// Staging also accepts a plain map from token hash to limit.
func Load(cfg config.Config) (*Quota, error) {
	q := &Quota{cfg: cfg, total: window{limit: defaultRPM}}
	if cfg.RPM != "" {
		n, err := strconv.Atoi(cfg.RPM)
		if err != nil || n < 1 || n > maxRPM {
			return nil, errors.New("invalid KUO_RPM")
		}
		q.total.limit = n
	}
	if cfg.LogLists != "" || cfg.PublicMain {
		public, err := newPublic(cfg.PublicRPM, cfg.PublicMain)
		if err != nil {
			return nil, err
		}
		q.public = public
	}
	if cfg.Clients == "" {
		return q, nil
	}
	data, err := os.ReadFile(cfg.Clients)
	if os.IsNotExist(err) && q.public != nil {
		return q, nil
	}
	if err != nil {
		return nil, err
	}
	q.read = sha256.Sum256(data)
	var allocations map[string]int
	if json.Unmarshal(data, &allocations) != nil || cfg.Stage == config.Production {
		if allocations, err = q.apply(data); err != nil {
			return nil, err
		}
	}
	if len(allocations) == 0 || len(allocations) > maxClients {
		return nil, errors.New("invalid client list")
	}
	q.clients = map[string]*window{}
	sum := 0
	for hash, limit := range allocations {
		if !tokenHash.MatchString(hash) || limit < 1 || limit > q.total.limit {
			return nil, errors.New("invalid client quota")
		}
		sum += limit
		q.clients[hash] = &window{limit: limit}
	}
	if sum > q.total.limit {
		return nil, errors.New("client allocations exceed KUO_RPM")
	}
	return q, nil
}

// Reload replaces the limits without forgetting the current minute. An
// invalid or foreign file leaves the running configuration untouched. The
// optional check sees the new limits before they apply.
func (q *Quota) Reload(check func(*Quota) error) error {
	next, err := Load(q.cfg)
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(next); err != nil {
			return err
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.clients == nil && next.clients != nil && q.public != nil:
		// The first file of a witness that started without one.
	case (q.file == nil) != (next.file == nil) || (q.clients == nil) != (next.clients == nil):
		return errors.New("changing the type of limits requires a restart")
	}
	if q.file != nil && !q.file.sameWitness(next.file) {
		return errors.New("limits belong to another witness")
	}
	for hash, client := range next.clients {
		if current := q.clients[hash]; current != nil {
			current.limit = client.limit
			next.clients[hash] = current
		}
	}
	q.total.limit, q.file, q.clients, q.read = next.total.limit, next.file, next.clients, next.read
	if q.public != nil {
		q.public.limit(next.public.total.limit)
	}
	return nil
}

// Changed reports whether the client file has other contents than the limits
// in force.
func (q *Quota) Changed() bool {
	if q.cfg.Clients == "" {
		return false
	}
	data, err := os.ReadFile(q.cfg.Clients)
	if err != nil {
		return false
	}
	read := sha256.Sum256(data)
	q.mu.Lock()
	defer q.mu.Unlock()
	return read != q.read
}

// SetShare bounds the concurrent requests of one client when there are more.
func (q *Quota) SetShare(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.share = n
}

// HasClients reports whether every submission needs a client token.
func (q *Quota) HasClients() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.clients != nil
}

// File returns the limits file in force, or nil.
func (q *Quota) File() *File {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.file
}

// Revision is the checksum of the limits file in force, or empty.
func (q *Quota) Revision() string {
	if file := q.File(); file != nil {
		return file.Policy.Checksum
	}
	return ""
}

// Known reports whether a request has the token of a client. It counts nothing.
func (q *Quota) Known(r *http.Request) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 64 {
		return false
	}
	hash := hashToken(token)
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.clients[hash] != nil
}

// Public returns the limits of submissions without a token, or nil when every
// submission is counted on arrival.
func (q *Quota) Public() *Public { return q.public }

// admitGuest bounds the simultaneous submissions without a token, which can
// only use the part that the clients leave free.
func (q *Quota) admitGuest() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.clients != nil && q.share > 0 && q.guests >= q.share {
		return false
	}
	q.guests++
	return true
}

func (q *Quota) guestDone() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.guests--
}

// admit returns the client whose slot has to be released, or a status.
func (q *Quota) admit(authorization string) (*window, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	var client *window
	if q.clients != nil {
		token, ok := strings.CutPrefix(authorization, "Bearer ")
		client = q.clients[hashToken(token)]
		if !ok || len(token) != 64 || client == nil {
			return nil, http.StatusUnauthorized
		}
		if q.share > 0 && len(q.clients) > 1 && client.active >= q.share {
			return nil, http.StatusServiceUnavailable
		}
	}
	if q.total.used(now) >= q.total.limit || (client != nil && client.used(now) >= client.limit) {
		q.refused++
		return nil, http.StatusTooManyRequests
	}
	q.total.accepted = append(q.total.accepted, now)
	if client != nil {
		client.accepted = append(client.accepted, now)
		client.active++
	}
	return client, 0
}

func (q *Quota) done(client *window) {
	if client == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	client.active--
}

// Observe records the duration of a durable update.
func (q *Quota) Observe(now time.Time, elapsed time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	second := now.Unix()
	s := &q.samples[second%sampleSeconds]
	if s.second != second || elapsed > s.slowest {
		*s = sample{second, elapsed}
	}
}

// estimate caps new reservations by the time that updates take. It uses the
// slowest of each second and then their upper quartile, so one slow write does
// not close the witness and a slow disk does. Without recent updates the
// witness offers no capacity.
func (q *Quota) estimate(now time.Time) int {
	var recent []time.Duration
	for _, s := range q.samples {
		if age := now.Unix() - s.second; age >= 0 && age < sampleSeconds && s.slowest > 0 {
			recent = append(recent, s.slowest)
		}
	}
	if len(recent) == 0 {
		return 0
	}
	slices.Sort(recent)
	lanes := 1
	if q.Logs != nil {
		lanes = min(max(q.Logs(), 1), parallelLogs)
	}
	return min(q.total.limit, lanes*int(time.Minute/recent[len(recent)*3/4]))
}

// Metrics returns the limits and their use in Prometheus text format.
func (q *Quota) Metrics() string {
	q.mu.Lock()
	defer q.mu.Unlock()
	revision := ""
	if q.file != nil {
		revision = fmt.Sprintf("kuorun_config_info{sha256=\"%s\"} 1\n", q.file.Policy.Checksum)
	}
	now := time.Now()
	public := ""
	if q.public != nil {
		public = q.public.metrics(now)
	}
	return revision + public + fmt.Sprintf("kuorun_limit_rpm %d\nkuorun_admission_rpm %d\nkuorun_used_rpm %d\nkuorun_limited_total %d\n",
		q.total.limit, q.estimate(now), q.total.used(now), q.refused)
}

// Wrap applies the limits to submissions.
func (q *Quota) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/add-checkpoint" {
			next.ServeHTTP(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, ref.MaxRequestBodyBytes)
		// Without client tokens a credential identifies nobody.
		if q.public != nil && (r.Header.Get("Authorization") == "" || !q.HasClients()) {
			if !q.admitGuest() {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			defer q.guestDone()
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), withoutToken{}, true)))
			return
		}
		client, code := q.admit(r.Header.Get("Authorization"))
		if code != 0 {
			switch code {
			case http.StatusTooManyRequests:
				w.Header().Set("Retry-After", "60")
			case http.StatusServiceUnavailable:
				w.Header().Set("Retry-After", "1")
			}
			w.WriteHeader(code)
			return
		}
		defer q.done(client)
		next.ServeHTTP(w, r)
	})
}
