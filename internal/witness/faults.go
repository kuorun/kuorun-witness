package witness

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/custody"
)

// fault is a reason to stop signing. All of them are retried but the last,
// because a full disk, an unreachable key service, a clock or the place of the
// outside counter can recover without the operator. Contradictory evidence stays closed until someone
// investigates.
type fault int

const (
	healthy fault = iota
	storageFault
	custodyFault
	clockFault
	counterFault
	integrityFault
)

var faultNames = [...]string{"none", "storage", "custody", "clock", "counter", "integrity"}

const (
	firstRetry = time.Second
	lastRetry  = 30 * time.Second
)

func classify(err error) fault {
	switch {
	case errors.Is(err, errIntegrity), errors.Is(err, custody.ErrMismatch):
		return integrityFault
	case errors.Is(err, custody.ErrUnreachable):
		return custodyFault
	case errors.Is(err, custody.ErrClock):
		return clockFault
	case errors.Is(err, errUncovered):
		return counterFault
	}
	return storageFault
}

// breaker remembers the current fault and when to retry it.
type breaker struct {
	mu         sync.Mutex
	current    fault
	retry      time.Time
	delay      time.Duration
	totals     [len(faultNames)]uint64
	trips      uint64 // Also those that change nothing.
	recoveries uint64
}

func (b *breaker) trip(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stop(err)
}

// stop needs the lock.
func (b *breaker) stop(err error) {
	kind := classify(err)
	b.trips++
	if b.current == integrityFault {
		return
	}
	if b.current != kind {
		b.totals[kind]++
		slog.Error("signing stopped", "fault", faultNames[kind], "error", err)
	}
	b.current = kind
	b.delay = min(max(2*b.delay, firstRetry), lastRetry)
	b.retry = time.Now().Add(b.delay)
}

func (b *breaker) kind() fault {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.current
}

// due returns the fault to retry, or healthy when there is nothing to do yet,
// and what recovered needs to know which one it was.
func (b *breaker) due() (kind fault, trips uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.current == integrityFault || time.Now().Before(b.retry) {
		return healthy, b.trips
	}
	return b.current, b.trips
}

// wait is how long a client should wait before it tries again.
func (b *breaker) wait() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.current == integrityFault {
		return lastRetry
	}
	return max(firstRetry, time.Until(b.retry))
}

// allow publishes what was stored if the witness may still sign. No fault can
// arrive between the decision and the publication: it either comes before and
// nothing is published, or after.
func (b *breaker) allow(check func() error, publish func()) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.current == healthy && b.pass(check, publish)
}

// recovered ends the fault that an attempt repaired and publishes what was
// waiting for it, in one step as in allow. A fault that arrived during the
// attempt was not part of it and stays, even if it is of the same kind.
func (b *breaker) recovered(trips uint64, check func() error, publish func()) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.trips != trips || b.current == integrityFault || !b.pass(check, publish) {
		return false
	}
	slog.Info("signing resumed", "fault", faultNames[b.current])
	b.current = healthy
	b.recoveries++
	return true
}

// pass needs the lock.
func (b *breaker) pass(check func() error, publish func()) bool {
	if err := check(); err != nil {
		b.stop(err)
		return false
	}
	publish()
	return true
}

// succeeded resets the delay. It only happens after a complete update.
func (b *breaker) succeeded() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.delay = 0
}

func (b *breaker) writeMetrics(w io.Writer) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for kind := storageFault; kind <= integrityFault; kind++ {
		active := 0
		if b.current == kind {
			active = 1
		}
		fmt.Fprintf(w, "kuorun_fault{kind=\"%s\"} %d\nkuorun_faults_total{kind=\"%s\"} %d\n", faultNames[kind], active, faultNames[kind], b.totals[kind])
	}
	fmt.Fprintf(w, "kuorun_recoveries_total %d\n", b.recoveries)
}

// watchedSigner records a failure of an external key while the state is still
// held. The protocol library may turn it into a generic error. What the key
// service refuses for one message says nothing about the next one.
type watchedSigner struct {
	note.Signer
	breaker *breaker
}

func (s watchedSigner) Sign(msg []byte) ([]byte, error) {
	signature, err := s.Signer.Sign(msg)
	if errors.Is(err, custody.ErrUnreachable) || errors.Is(err, custody.ErrMismatch) || errors.Is(err, custody.ErrClock) {
		s.breaker.trip(err)
		return nil, errUnavailable
	}
	return signature, err
}
