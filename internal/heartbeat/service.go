package heartbeat

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/submission"
	"kuo.run/witness/internal/version"
)

const (
	submitTimeout = 10 * time.Second
	roundTimeout  = 50 * time.Second // Every round ends before the next one.
	spread        = 20 * time.Second
	simultaneous  = 128
	// Witnesses that failed the last time have fewer places, so that a round
	// full of dead ones does not take the time of the others.
	doubtful     = 32
	signAttempts = 3
	signRetry    = 2 * time.Second

	// staleAfter is when a missing round shows in the probes.
	staleAfter = 150 * time.Second
	stallAfter = 3 * time.Minute
)

// Service submits one checkpoint a minute to each witness of a file.
type Service struct {
	http.Handler
	deployment config.Deployment
	verifier   string // Verifier key of the log.
	path       string // List of witnesses.
	history    history
	signer     note.Signer
	client     *submission.Client
	spread     time.Duration

	opened time.Time
	round  atomic.Int64 // Start of the last round, since opened.
	signed atomic.Int64 // Time of the last signature, in seconds.
	size   atomic.Uint64

	mu        sync.Mutex
	followers map[string]*follower
	read      int64 // When the list was read, in seconds.
	complaint string
}

// follower is what the process remembers of a witness.
type follower struct {
	target
	known    uint64 // Size that it has signed, as far as we know.
	accepted uint64
	failed   uint64
	last     int64 // Time of the last success, in seconds.
	elapsed  time.Duration
	took     time.Duration // Of the last success, without the distance.
	down     bool
}

// Open reads the description of the log. A list of witnesses that is missing or
// invalid is not an error, because it is read again every minute. Nil selects
// AWS KMS.
func Open(d config.Deployment, description, targets string, api custody.SignAPI) (*Service, error) {
	id, err := read(d, description, api)
	if err != nil {
		return nil, err
	}
	s := &Service{
		deployment: d,
		verifier:   id.verifier,
		path:       targets,
		history:    newHistory(id.start),
		signer:     id.signer,
		spread:     spread,
		opened:     time.Now(),
		followers:  map[string]*follower{},
		client:     submission.NewClient(submitTimeout),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if time.Since(time.Unix(s.signed.Load(), 0)) > staleAfter {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /metrics", s.writeMetrics)
	s.Handler = mux
	return s, nil
}

// OnlyPublic refuses the witnesses whose address is not public.
func (s *Service) OnlyPublic() { s.client.OnlyPublic() }

// Reload reads the list of witnesses again.
func (s *Service) Reload() error { return s.refresh() }

// Stalled reports that the rounds have stopped.
func (s *Service) Stalled() bool {
	return time.Since(s.opened)-time.Duration(s.round.Load()) > stallAfter
}

// Run starts a round at once and then at the beginning of every minute.
func (s *Service) Run(ctx context.Context) {
	for ctx.Err() == nil {
		s.round.Store(int64(time.Since(s.opened)))
		s.beat(ctx, time.Now())
		// The clock may have changed, so it is asked again.
		now := time.Now().Round(0)
		timer := time.NewTimer(now.Truncate(time.Minute).Add(time.Minute).Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// beat signs the log as it is at a given time and submits it to every witness.
// It returns when all of them have answered or the round ends.
func (s *Service) beat(ctx context.Context, now time.Time) {
	if err := s.refresh(); err != nil {
		s.complain(err)
	} else {
		s.complain(nil)
	}
	size := s.history.size(now)
	if size == 0 {
		slog.Info("the log has not started", "start", s.history.start.Format(time.RFC3339))
		return
	}
	switch signed := s.size.Load(); {
	case size == signed:
		return // The timer was early.
	case size < signed:
		// A clock that went back must not show an older log.
		slog.Error("system clock is behind the last checkpoint", "size", size, "signed", signed)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, roundTimeout)
	defer cancel()
	checkpoint, err := s.checkpoint(ctx, size)
	if err != nil {
		slog.Error("checkpoint not signed", "size", size, "error", err)
		return
	}
	s.size.Store(size)
	s.signed.Store(time.Now().Unix())

	s.mu.Lock()
	targets := map[*follower]bool{}
	for _, w := range s.followers {
		targets[w] = w.down
	}
	s.mu.Unlock()
	healthy, failing := make(chan struct{}, simultaneous), make(chan struct{}, doubtful)
	var group sync.WaitGroup
	for w, down := range targets {
		places := healthy
		if down {
			places = failing
		}
		group.Go(func() {
			if !wait(ctx, s.offset(w.Name)) {
				return
			}
			select {
			case places <- struct{}{}:
				defer func() { <-places }()
			case <-ctx.Done():
				s.record(w, submission.Reply{}, 0, errors.New("no time left in this minute"))
				return
			}
			start := time.Now()
			reply, err := s.client.Submit(ctx, submission.Request{
				URL: w.URL, Known: w.known, Size: size, Checkpoint: checkpoint,
				Proof: func(old uint64) ([][]byte, error) { return s.history.Consistency(old, size) },
			})
			if errors.Is(ctx.Err(), context.Canceled) {
				return // The service is stopping. It says nothing of the witness.
			}
			elapsed := time.Since(start)
			// Anyone can answer with a line that looks like a cosignature.
			if err == nil && len(w.Keys) > 0 && w.trust.Verify(s.deployment, []byte(checkpoint+reply.Signatures)) != nil {
				err = errors.New("the reply does not have the cosignatures of the witness")
			}
			s.record(w, reply, elapsed, err)
		})
	}
	group.Wait()
}

// offset gives each witness its own moment, the same in every minute.
func (s *Service) offset(name string) time.Duration {
	if s.spread <= 0 {
		return 0
	}
	h := fnv.New64a()
	io.WriteString(h, name)
	return time.Duration(h.Sum64() % uint64(s.spread))
}

func wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Service) checkpoint(ctx context.Context, size uint64) (string, error) {
	if err := s.history.Grow(size); err != nil {
		return "", err
	}
	root, err := s.history.Root(size)
	if err != nil {
		return "", err
	}
	text := log.Checkpoint{Origin: s.deployment.Log, Size: size, Hash: root}.Marshal()
	for attempt := range signAttempts {
		if attempt > 0 && !wait(ctx, signRetry) {
			break
		}
		var signed []byte
		if signed, err = note.Sign(&note.Note{Text: string(text)}, s.signer); err == nil {
			return string(signed), nil
		}
	}
	return "", err
}

func (s *Service) record(w *follower, reply submission.Reply, elapsed time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if elapsed > 0 {
		w.known, w.elapsed = reply.Size, elapsed
	}
	if err == nil {
		w.accepted++
		w.last, w.took = time.Now().Unix(), reply.Took
		if w.down {
			slog.Info("witness signs again", "witness", w.Name)
		}
	} else {
		w.failed++
		if !w.down {
			slog.Warn("submission not accepted", "witness", w.Name, "error", err)
		}
	}
	w.down = err != nil
}

// refresh applies the list of witnesses. An invalid one changes nothing.
func (s *Service) refresh() error {
	targets, err := readTargets(s.deployment, s.verifier, s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]*follower, len(targets))
	for _, t := range targets {
		if current := s.followers[t.Name]; current != nil && current.URL == t.URL && slices.Equal(current.Keys, t.Keys) {
			next[t.Name] = current
		} else {
			next[t.Name] = &follower{target: t}
		}
	}
	s.followers, s.read = next, time.Now().Unix()
	return nil
}

// complain logs a fault of the list once, until it changes.
func (s *Service) complain(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != "" && text != s.complaint {
		slog.Error("list of witnesses not read, the last one continues", "error", err)
	}
	s.complaint = text
}

func (s *Service) writeMetrics(out http.ResponseWriter, _ *http.Request) {
	out.Header().Set("Content-Type", "text/plain; version=0.0.4")
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(out, "kuorun_build_info{version=\"%s\"} 1\n", version.String())
	fmt.Fprintf(out, "kuorun_heartbeat_size %d\nkuorun_heartbeat_signed_seconds %d\n", s.size.Load(), s.signed.Load())
	fmt.Fprintf(out, "kuorun_heartbeat_witnesses %d\nkuorun_heartbeat_list_read_seconds %d\n", len(s.followers), s.read)
	names := slices.Sorted(maps.Keys(s.followers))
	for _, metric := range []struct {
		name, kind string
		value      func(*follower) any
	}{
		{"last_success_seconds", "gauge", func(w *follower) any { return w.last }},
		{"accepted_total", "counter", func(w *follower) any { return w.accepted }},
		{"failed_total", "counter", func(w *follower) any { return w.failed }},
		{"duration_seconds", "gauge", func(w *follower) any { return w.elapsed.Seconds() }},
		{"answer_seconds", "gauge", func(w *follower) any { return w.took.Seconds() }},
	} {
		fmt.Fprintf(out, "# TYPE kuorun_heartbeat_%s %s\n", metric.name, metric.kind)
		for _, name := range names {
			fmt.Fprintf(out, "kuorun_heartbeat_%s{witness=%q} %v\n", metric.name, name, metric.value(s.followers[name]))
		}
	}
}
