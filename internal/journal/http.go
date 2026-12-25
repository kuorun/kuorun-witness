package journal

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"kuo.run/witness/internal/version"
)

// waitLimit is when records without their cosignatures show in the probes.
const waitLimit = 5 * time.Minute

// Handler lets the programs of this host add records. It has no way to read
// them, so a program never sees what others did.
func (j *Journal) Handler() http.Handler {
	places := make(chan struct{}, 64)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /records", func(w http.ResponseWriter, r *http.Request) {
		// Without the token any page open in a browser of this host could write.
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !same(token, j.token) {
			http.Error(w, "missing or wrong token", http.StatusUnauthorized)
			return
		}
		if kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); kind != "application/json" {
			http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
			return
		}
		select {
		case places <- struct{}{}:
			defer func() { <-places }()
		case <-r.Context().Done():
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxEvent))
		if err != nil {
			http.Error(w, fmt.Sprintf("an event has at most %d bytes", MaxEvent), http.StatusRequestEntityTooLarge)
			return
		}
		added, err := j.Add(r.Context(), body)
		if invalid := (invalidEvent{}); errors.As(err, &invalid) {
			http.Error(w, invalid.Error(), http.StatusBadRequest)
			return
		} else if err != nil {
			http.Error(w, "not stored", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(added)
	})
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if j.failing.Load() || j.waiting() > waitLimit {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /metrics", j.writeMetrics)
	return mux
}

// same compares without telling how much of the token is right.
func same(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

// waiting is how long the first record without its cosignatures has been there.
func (j *Journal) waiting() time.Duration {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.oldest.IsZero() {
		return 0
	}
	return time.Since(j.oldest)
}

func (j *Journal) writeMetrics(out http.ResponseWriter, _ *http.Request) {
	out.Header().Set("Content-Type", "text/plain; version=0.0.4")
	failing := 0
	if j.failing.Load() {
		failing = 1
	}
	fmt.Fprintf(out, "kuorun_build_info{version=%q} 1\n", version.String())
	fmt.Fprintf(out, "kuorun_journal_records %d\nkuorun_journal_witnessed_records %d\n", j.size.Load(), j.quorum.Load())
	fmt.Fprintf(out, "kuorun_journal_waiting_seconds %.0f\nkuorun_journal_storage_failing %d\n", j.waiting().Seconds(), failing)
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, name := range slices.Sorted(maps.Keys(j.witnesses)) {
		s := j.witnesses[name]
		fmt.Fprintf(out, "kuorun_journal_accepted_total{witness=%q} %d\n", name, s.accepted.Load())
		fmt.Fprintf(out, "kuorun_journal_failed_total{witness=%q} %d\n", name, s.failed.Load())
		fmt.Fprintf(out, "kuorun_journal_last_success_seconds{witness=%q} %d\n", name, s.last.Load())
	}
}

// Reload reviews the list of witnesses. The next round applies it.
func (j *Journal) Reload() error {
	_, err := j.readNetwork()
	return err
}
