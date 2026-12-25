package witness

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	ready       = "ready"
	maintenance = "maintenance"
	unavailable = "unavailable"

	// readinessAge is how long a public probe repeats the last answer.
	readinessAge = time.Second
	// probeWait is how long any probe waits for the volumes to answer.
	probeWait = time.Second
)

// prober asks for the health of the witness, one question at a time. A volume
// that does not answer blocks whoever reads it, even to see whether there is
// maintenance, and a probe has to say so.
type prober struct {
	ask func() string

	mu    sync.Mutex
	at    time.Time
	last  string
	asked chan struct{} // Closed with the answer. Nil when nobody is asking.
}

// state returns an answer that is not older than an age.
func (p *prober) state(age time.Duration) string {
	p.mu.Lock()
	if p.asked == nil {
		if p.last != "" && time.Since(p.at) < age {
			defer p.mu.Unlock()
			return p.last
		}
		p.asked = make(chan struct{})
		go func() {
			state := p.ask()
			p.mu.Lock()
			defer p.mu.Unlock()
			p.last, p.at = state, time.Now()
			close(p.asked)
			p.asked = nil
		}()
	}
	asked := p.asked
	p.mu.Unlock()
	timer := time.NewTimer(probeWait)
	defer timer.Stop()
	select {
	case <-asked:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.last
	case <-timer.C:
		return unavailable
	}
}

// health describes the witness by its main log. A closed log from a list is
// reported apart, because the others continue.
//
// It never waits for the writer. A probe that blocks on a slow disk or a
// remote key service cannot report either of them.
func (s *store) health() string {
	paused, broken := drained(s.root)
	if paused {
		return maintenance
	}
	if !s.available() || s.stalled() {
		return unavailable
	}
	if !s.tryAcquire() {
		return ready
	}
	defer s.release()
	checkpoint, err := s.read()
	if err = errors.Join(broken, err); err != nil {
		s.fail(err)
		return unavailable
	}
	if s.checkClock(checkpoint, time.Now().Unix()) != nil {
		return unavailable
	}
	return ready
}

func (w *Witness) writeHealth(out io.Writer) {
	state, s := w.probe.state(0), w.main
	for _, name := range []string{ready, maintenance, unavailable} {
		value := 0
		if name == state {
			value = 1
		}
		fmt.Fprintf(out, "kuorun_%s %d\n", name, value)
	}
	s.breaker.writeMetrics(out)
	fmt.Fprintf(out, "kuorun_checkpoint_size %d\nkuorun_checkpoint_time_seconds %d\nkuorun_clock_behind_seconds %d\n", s.treeSize.Load(), s.signedAt.Load(), s.clockBehind(time.Now().Unix()))
	fmt.Fprintf(out, "kuorun_conflicts_total %d\nkuorun_conflict_evidence %d\n", s.conflicts.Load(), ConflictFiles(s.root))
}

// Public returns the handler of a listener that anyone can reach: submissions,
// checkpoints when they can be read, and the probe of a load balancer. Metrics
// and limits stay on the monitor address.
func (w *Witness) Public() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /add-checkpoint", w)
	if w.reads {
		mux.Handle("GET /{log}/checkpoint", w)
	}
	mux.HandleFunc("GET /readyz", func(out http.ResponseWriter, _ *http.Request) {
		out.Header().Set("Cache-Control", "no-store")
		// Each answer reads both volumes, so a flood of probes must not repeat it.
		if w.probe.state(readinessAge) == ready {
			out.WriteHeader(http.StatusNoContent)
			return
		}
		out.Header().Set("Retry-After", "1")
		out.WriteHeader(http.StatusServiceUnavailable)
	})
	return mux
}

// Monitor returns the handler of the local monitor address: probes, metrics
// and, on request, the last cosigned checkpoints for an observer. It must only
// be served on the loopback interface.
func (w *Witness) Monitor(checkpoint bool) http.Handler {
	mux := http.NewServeMux()
	for _, path := range []string{"/metrics", "/livez", "/readyz"} {
		mux.Handle("GET "+path, w)
	}
	if checkpoint {
		mux.HandleFunc("GET /{log}/checkpoint", w.serveLocal)
	}
	return mux
}
