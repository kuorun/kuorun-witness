// Package admission bounds the concurrent work of a process and serves its
// probes and metrics. The witness and the gateway share it.
package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	ref "github.com/transparency-dev/witness/witness"

	"kuo.run/witness/internal/version"
)

const (
	defaultSlots = 16

	// A submission has at most 64 KiB, so an honest one arrives at once.
	uploadTime = 2 * time.Second
	maxUploads = 256
	// Submissions with the token of a client have places of their own, which
	// nobody else can hold with slow uploads.
	maxKnownUploads = 64
)

var started = time.Now()

// Gate admits a limited number of simultaneous submissions. Every hook is
// optional.
type Gate struct {
	// Ready answers GET /readyz. It must not wait for work in progress.
	Ready func(context.Context) bool
	// Wait is asked once a submission holds a slot. It returns how long the
	// client has to wait, or zero when the work is accepted.
	Wait func() time.Duration
	// Known reports whether a request has the token of a client.
	Known func(*http.Request) bool
	// Revision names the limits in force. A gateway compares it with its own.
	Revision func() string
	// Metrics writes the state behind the gate.
	Metrics func(io.Writer)
	// Expiry is the end of the transport certificate.
	Expiry func() time.Time

	slots   chan struct{}
	uploads chan struct{} // Submissions whose body is still arriving.
	known   chan struct{} // The same, for the clients.
	busy    atomic.Uint64
	traffic traffic
}

// New returns a gate. The limit is the text of KUO_MAX_INFLIGHT, and empty
// means the default.
func New(limit string) (*Gate, error) {
	slots := defaultSlots
	if limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n < 1 || n > 256 {
			return nil, errors.New("invalid KUO_MAX_INFLIGHT")
		}
		slots = n
	}
	return &Gate{slots: make(chan struct{}, slots), uploads: make(chan struct{}, maxUploads), known: make(chan struct{}, maxKnownUploads)}, nil
}

// Slots is the number of simultaneous submissions.
func (g *Gate) Slots() int { return cap(g.slots) }

// Share is what one client may hold, so that slow uploads leave room for the
// other clients.
func (g *Gate) Share() int { return max(1, cap(g.slots)/2) }

// Wrap serves the probes, counts submissions and passes on the rest.
func (g *Gate) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch {
		case read && r.URL.Path == "/livez":
			w.WriteHeader(http.StatusNoContent)
			return
		case read && r.URL.Path == "/readyz":
			g.serveReady(w, r)
			return
		case read && r.URL.Path == "/metrics":
			g.writeMetrics(w)
		case r.Method == http.MethodPost && r.URL.Path == "/add-checkpoint":
			start, recorded := time.Now(), &reply{ResponseWriter: w}
			defer func() { g.traffic.record(recorded.code, time.Since(start)) }()
			if !g.receive(recorded, r) {
				return
			}
			release, ok := g.admit(recorded)
			if !ok {
				return
			}
			defer release()
			w = recorded
		}
		next.ServeHTTP(w, r)
	})
}

// receive reads the body before the submission takes a slot. A slow or
// unfinished upload then only holds its own connection.
func (g *Gate) receive(w *reply, r *http.Request) bool {
	uploads := g.uploads
	if g.Known != nil && g.Known(r) {
		uploads = g.known
	}
	select {
	case uploads <- struct{}{}:
		defer func() { <-uploads }()
	default:
		g.refuse(w)
		return false
	}
	// Without support for deadlines the timeout of the server applies.
	connection := http.NewResponseController(w.ResponseWriter)
	connection.SetReadDeadline(time.Now().Add(uploadTime))
	body, err := io.ReadAll(http.MaxBytesReader(w.ResponseWriter, r.Body, ref.MaxRequestBodyBytes))
	if err != nil {
		var large *http.MaxBytesError
		var late net.Error
		code := http.StatusBadRequest
		if errors.As(err, &large) {
			code = http.StatusRequestEntityTooLarge
		} else if errors.As(err, &late) && late.Timeout() {
			code = http.StatusRequestTimeout
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(code)
		return false
	}
	// The server watches the connection while the submission is processed.
	connection.SetReadDeadline(time.Time{})
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

func (g *Gate) refuse(w http.ResponseWriter) {
	g.busy.Add(1)
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusServiceUnavailable)
}

// admit reserves a slot before it asks whether work is accepted. A drain
// followed by an empty inflight gauge can then not miss an admitted request.
func (g *Gate) admit(w http.ResponseWriter) (release func(), ok bool) {
	select {
	case g.slots <- struct{}{}:
		release = func() { <-g.slots }
	default:
		g.refuse(w)
		return nil, false
	}
	if g.Wait != nil {
		if wait := g.Wait(); wait > 0 {
			release()
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			w.WriteHeader(http.StatusServiceUnavailable)
			return nil, false
		}
	}
	return release, true
}

func (g *Gate) serveReady(w http.ResponseWriter, r *http.Request) {
	if g.Ready != nil && !g.Ready(r.Context()) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if g.Revision != nil {
		if revision := g.Revision(); revision != "" {
			w.Header().Set("X-Kuorun-Configuration", revision)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gate) writeMetrics(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "kuorun_inflight %d\nkuorun_inflight_limit %d\nkuorun_busy_total %d\n", len(g.slots), cap(g.slots), g.busy.Load())
	if g.Metrics != nil {
		g.Metrics(w)
	}
	fmt.Fprintf(w, "kuorun_build_info{version=\"%s\"} 1\nkuorun_start_time_seconds %d\n", version.String(), started.Unix())
	if g.Expiry != nil {
		fmt.Fprintf(w, "kuorun_tls_expiry_seconds %d\n", g.Expiry().Unix())
	}
	g.traffic.write(w)
}

// reply records the status and turns an internal failure into a temporary
// one. A client should retry against this node instead of dropping it.
type reply struct {
	http.ResponseWriter
	code int
}

func (r *reply) WriteHeader(code int) {
	if code == http.StatusInternalServerError {
		code = http.StatusServiceUnavailable
		r.Header().Set("Retry-After", "1")
	}
	if code == http.StatusTooManyRequests && r.Header().Get("Retry-After") == "" {
		r.Header().Set("Retry-After", "60")
	}
	r.code = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *reply) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}
