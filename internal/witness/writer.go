package witness

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	ref "github.com/transparency-dev/witness/witness"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/limits"
)

const (
	turnWait   = 4 * time.Second
	stallAfter = 10 * time.Second

	maintenanceWait = 30 * time.Second

	// maxWaiting is how many submissions without a token wait for the turn of
	// one log. More would only take the places of the other logs.
	maxWaiting = 2

	// maxAttempts is how often a log from a list may stop the others.
	maxAttempts = 3
)

// closeWait is what an update or a recovery has to finish when the process ends.
var closeWait = 3 * time.Second

// writer is the only process that updates an installation. Its logs share both
// volumes and the keys. Each of them has its own evidence and its own turn, so
// a slow signature or write of one log does not hold back the others.
type writer struct {
	stage   string
	root    string
	main    *store
	keys    *custody.Keys
	public  *limits.Public
	custody func() error    // Checks external keys. Nil for local ones.
	updated func(time.Time) // Called after each durable update with its start.
	persist func(path string, data []byte) error
	outside *outside // Nil without an outside counter.

	closing sync.Mutex
	lock    *os.File // Nil once closed.
	// updates is shared by every goroutine that has the turn of a log. A
	// recovery holds it alone, so that no update is in progress meanwhile.
	updates   sync.RWMutex
	busy      busy
	breaker   breaker
	failures  failures
	conflicts atomic.Uint64

	// unreadable counts the directories of logs that could not be opened.
	unreadable int

	mu       sync.RWMutex
	byOrigin map[string]*store
	byHash   map[string]*store
}

// busy knows since when each log is in use. A recovery counts as nil.
type busy struct {
	mu    sync.Mutex
	since map[*store]time.Time
}

func (b *busy) begin(s *store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.since[s] = time.Now()
}

func (b *busy) end(s *store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.since, s)
}

// longest is the age of the oldest operation in progress.
func (b *busy) longest() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	var age time.Duration
	for _, since := range b.since {
		age = max(age, time.Since(since))
	}
	return age
}

// failures are the logs to settle after a fault.
type failures struct {
	mu   sync.Mutex
	logs map[*store]bool
}

func (f *failures) add(s *store) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs[s] = true
}

func (f *failures) all() []*store {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Collect(maps.Keys(f.logs))
}

func (f *failures) settled(s *store) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.logs, s)
}

func newWriter(d config.Deployment, root string, keys *custody.Keys) *writer {
	w := &writer{
		stage:    d.Stage,
		root:     root,
		keys:     keys,
		custody:  keys.Check,
		persist:  durable.Write,
		busy:     busy{since: map[*store]time.Time{}},
		failures: failures{logs: map[*store]bool{}},
		byOrigin: map[string]*store{},
		byHash:   map[string]*store{},
	}
	w.main = &store{writer: w, turn: make(chan struct{}, 1), log: d.Log, key: keys.Identity.LogKey, binding: keys.Binding, verifiers: keys.Verifiers}
	w.add(w.main)
	return w
}

func (w *writer) add(s *store) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.byOrigin[s.log] = s
	w.byHash[hashOrigin(s.log)] = s
}

// find returns the log with an origin, or nil.
func (w *writer) find(origin string) *store {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.byOrigin[origin]
}

func (w *writer) count() int {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return len(w.byOrigin)
}

// all returns the logs in no particular order.
func (w *writer) all() []*store {
	w.mu.RLock()
	defer w.mu.RUnlock()
	logs := make([]*store, 0, len(w.byOrigin))
	for _, s := range w.byOrigin {
		logs = append(logs, s)
	}
	return logs
}

// Init takes the writer lock and verifies the state. The protocol library
// calls it once.
func (w *writer) Init(context.Context) error {
	lock, err := takeLock(w.root)
	if err != nil {
		return err
	}
	// Nothing is written on volumes that turn out to be the old ones.
	if err = w.outside.start(); err == nil {
		err = w.main.open()
	}
	if err == nil {
		err = w.openFollowed()
	}
	if err != nil {
		lock.Close()
		return err
	}
	// The number outside has just confirmed that these volumes are the last ones.
	w.breaker.allow(w.outside.check, w.show)
	w.lock = lock
	return nil
}

// show publishes what every log has stored. No update may be in progress.
func (w *writer) show() {
	for _, s := range w.all() {
		s.show()
	}
}

// takeLock admits a single writer. Closing the file releases it.
func takeLock(root string) (*os.File, error) {
	lock, err := os.Open(filepath.Join(root, installation.Lock))
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// Latest implements the persistence of the protocol library.
func (w *writer) Latest(ctx context.Context, origin string) ([]byte, error) {
	s := w.find(origin)
	if s == nil {
		return nil, ref.ErrUnknownLog
	}
	return s.latest(ctx)
}

// Update implements the persistence of the protocol library. The callback
// receives the accepted checkpoint and returns its cosigned replacement.
func (w *writer) Update(ctx context.Context, origin string, replace func([]byte) ([]byte, error)) error {
	s := w.find(origin)
	if s == nil {
		return ref.ErrUnknownLog
	}
	return s.update(ctx, replace)
}

// acquire waits for the turn of a log. Waiters give up when their client leaves
// or the disk stops answering, and nobody waits for a recovery.
func (s *store) acquire(ctx context.Context) error {
	if submitted(ctx).guest {
		select {
		case s.turn <- struct{}{}:
			if !s.enter() {
				return errUnavailable
			}
			return nil
		default:
		}
		defer s.waiting.Add(-1)
		if s.waiting.Add(1) > maxWaiting {
			return errUnavailable
		}
	}
	ctx, cancel := context.WithTimeout(ctx, turnWait)
	defer cancel()
	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-s.turn
		return err
	}
	if !s.enter() {
		return errUnavailable
	}
	return nil
}

func (s *store) tryAcquire() bool {
	select {
	case s.turn <- struct{}{}:
		return s.enter()
	default:
		return false
	}
}

// enter needs the turn of the log, and gives it back during a recovery.
func (s *store) enter() bool {
	if !s.updates.TryRLock() {
		<-s.turn
		return false
	}
	s.busy.begin(s)
	return true
}

func (s *store) release() {
	s.busy.end(s)
	s.updates.RUnlock()
	<-s.turn
}

// stalled reports an operation that has taken too long, usually blocked I/O. It
// must never wait for that operation.
func (w *writer) stalled() bool { return w.busy.longest() > stallAfter }

// wait returns how long a client has to wait before the witness signs again,
// or zero when it can sign now.
func (w *writer) wait() time.Duration {
	switch {
	case Paused(w.root):
		return maintenanceWait
	case !w.available():
		return w.breaker.wait()
	case w.stalled():
		return stallAfter
	}
	return 0
}

// available reports whether the witness may sign. When the delay of a fault
// has passed it starts one attempt in the background, so that neither probes
// nor clients wait for the disk or the key service.
func (w *writer) available() bool {
	if w.breaker.kind() == healthy {
		err := w.outside.check()
		if err == nil {
			return true
		}
		w.breaker.trip(err)
	}
	if kind, _ := w.breaker.due(); kind != healthy && w.updates.TryLock() {
		w.busy.begin(nil)
		go func() {
			defer w.updates.Unlock()
			defer w.busy.end(nil)
			// Another attempt can have ended since the question above.
			kind, trips := w.breaker.due()
			if kind == healthy {
				return
			}
			if err := w.revive(kind); err != nil {
				w.breaker.trip(err)
				return
			}
			w.breaker.recovered(trips, w.outside.check, w.show)
		}()
	}
	return false
}

// revive repeats the checks of a cold start for the logs that failed. The main
// log goes first and always completes a durable write on both volumes. No update
// may be in progress.
func (w *writer) revive(kind fault) error {
	if err := w.main.restore(); err != nil {
		return err
	}
	for _, s := range w.failures.all() {
		if s != w.main {
			if err := s.restore(); err != nil && !s.shut(err) && !s.abandon(err) {
				return err
			}
		}
		w.failures.settled(s)
	}
	if (kind == custodyFault || kind == clockFault) && w.custody != nil {
		if err := w.custody(); err != nil {
			return err
		}
	}
	return nil
}
