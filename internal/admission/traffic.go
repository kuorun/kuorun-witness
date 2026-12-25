package admission

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"time"
)

// Upper bounds in seconds. The last ones cover remote signing and a full wait
// for the state.
var bounds = [...]float64{.002, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// Histogram counts durations without labels, so it never names a client or a
// log.
type Histogram struct {
	mu      sync.Mutex
	buckets [len(bounds)]uint64
	count   uint64
	sum     float64
}

// Record adds one duration.
func (h *Histogram) Record(elapsed time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	seconds := elapsed.Seconds()
	for i, bound := range bounds {
		if seconds <= bound {
			h.buckets[i]++
		}
	}
	h.count++
	h.sum += seconds
}

// Write prints the histogram in Prometheus text format.
func (h *Histogram) Write(w io.Writer, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fmt.Fprintf(w, "# TYPE %s histogram\n", name)
	for i, bound := range bounds {
		fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", name, bound, h.buckets[i])
	}
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %g\n%s_count %d\n", name, h.count, name, h.sum, name, h.count)
}

// traffic counts every reply to a submission, also the refusals.
type traffic struct {
	mu       sync.Mutex
	codes    map[int]uint64
	duration Histogram
}

func (t *traffic) record(code int, elapsed time.Duration) {
	t.mu.Lock()
	if t.codes == nil {
		t.codes = map[int]uint64{}
	}
	t.codes[code]++
	t.mu.Unlock()
	t.duration.Record(elapsed)
}

func (t *traffic) write(w io.Writer) {
	t.mu.Lock()
	fmt.Fprintln(w, "# TYPE kuorun_requests_total counter")
	for _, code := range slices.Sorted(maps.Keys(t.codes)) {
		fmt.Fprintf(w, "kuorun_requests_total{code=\"%d\"} %d\n", code, t.codes[code])
	}
	t.mu.Unlock()
	t.duration.Write(w, "kuorun_request_seconds")
}
