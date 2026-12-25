package witness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	ref "github.com/transparency-dev/witness/witness"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/limits"
)

var (
	errIntegrity   = errors.New("continuity evidence does not match")
	errUnavailable = errors.New("witness unavailable")
	errClock       = errors.New("system clock is behind the last cosignature")
	errWentBack    = fmt.Errorf("%w: the volumes went back while the witness was running", errIntegrity)
)

// store is the durable state of one log. The guard lives outside the backup
// set. An update crosses both volumes in three durable steps:
//
//	guard/next    marker of the accepted state followed by its replacement's
//	state/latest  the replacement
//	guard/head    marker of the replacement
//
// The cosignature leaves the process only after the third. An interruption
// leaves the accepted state or the one replacement named in guard/next, so a
// restart can finish the update. Any other pair of volumes was restored or
// altered and stops the witness.
type store struct {
	*writer
	turn      chan struct{} // Held by the one goroutine that uses this state.
	log       string        // Origin.
	key       string        // Verifier key of the log.
	dir       string        // Below state and guard. Empty for the main log.
	binding   []byte
	verifiers []note.Verifier
	recovery  string                       // Independent checkpoint that must match.
	entry     string                       // Stored entry of the list. Only Follow changes it.
	daily     atomic.Pointer[limits.Daily] // Allowance of a log from a list.

	// marks are those of the accepted checkpoint and of the one that a failed
	// write may have left on the disk. Both volumes can go back together while
	// the process runs, and only its memory knows. They need the turn.
	marks    [2][]byte
	waiting  atomic.Int32 // Submissions without a token that wait for the turn.
	attempts int          // Failed ones to settle it alone. Needs the turn.
	missing  time.Time    // Since when no list has it. Only Follow uses it.
	unlisted atomic.Bool  // Paused because it left the lists.
	closed   atomic.Bool  // Its evidence does not match or cannot be read.
	signedAt atomic.Int64
	treeSize atomic.Uint64
	// published is what anyone may read. withheld is a stored checkpoint that
	// waits until the witness may sign. It needs the turn.
	published atomic.Pointer[publication]
	withheld  *publication
}

func (s *store) path(name string) string {
	volume, file := filepath.Split(name)
	return filepath.Join(s.root, volume, s.dir, file)
}

func (s *store) mark(checkpoint []byte) []byte { return installation.Mark(s.binding, checkpoint) }

// fail records why an operation of this log could not be completed. Its turn
// must be held.
func (s *store) fail(err error) {
	if s.shut(err) {
		return
	}
	s.failures.add(s)
	s.breaker.trip(err)
}

// shut closes a log from a list when its own evidence does not match, until
// the next start. The other logs have their own evidence and continue. In the
// main log the same finding stops the witness.
func (s *store) shut(err error) bool {
	if s == s.main || !errors.Is(err, errIntegrity) {
		return false
	}
	if !s.closed.Swap(true) {
		slog.Error("log closed", "origin", s.log, "error", err)
	}
	return true
}

// abandon closes a log from a list that cannot be stored although the main log
// can, so that a damaged file does not stop the others.
func (s *store) abandon(err error) bool {
	if s.attempts++; s.attempts < maxAttempts {
		return false
	}
	s.closed.Store(true)
	slog.Error("log closed", "origin", s.log, "error", err)
	return true
}

// ended reports whether the operator stopped following the log.
func (s *store) ended() bool {
	if s == s.main {
		return false
	}
	_, err := os.Lstat(s.path(installation.Ended))
	return !errors.Is(err, fs.ErrNotExist)
}

// open verifies everything before it writes, so a rejected restore keeps the
// evidence found on both volumes.
func (s *store) open() error {
	checkpoint, interrupted, err := s.load()
	if err != nil {
		return err
	}
	if s.recovery != "" {
		if err := s.checkRecovery(checkpoint); err != nil {
			return err
		}
	}
	for _, name := range []string{installation.State, installation.Marker} {
		durable.Discard(filepath.Dir(s.path(name)))
	}
	return s.adopt(checkpoint, interrupted)
}

// restore repeats the checks of open after a fault and always writes the state
// again.
func (s *store) restore() error {
	checkpoint, _, err := s.load()
	if err != nil {
		return err
	}
	if !s.remembers(checkpoint, true) {
		return errWentBack
	}
	return s.adopt(checkpoint, true)
}

// remembers compares a stored checkpoint with what this process accepted. After
// a fault it can also be the one that was being written.
func (s *store) remembers(checkpoint []byte, afterFault bool) bool {
	mark := s.mark(checkpoint)
	return s.marks[0] == nil || bytes.Equal(mark, s.marks[0]) || afterFault && bytes.Equal(mark, s.marks[1])
}

// adopt verifies a stored checkpoint, writes it again if it has to and only
// then takes it as current. What a failed sync left in the page cache must not
// be read by anyone before it is on the disk.
func (s *store) adopt(checkpoint []byte, write bool) error {
	var c cosigned
	if len(checkpoint) > 0 {
		var err error
		if c, err = s.verify(checkpoint); err != nil {
			return err
		}
	}
	if write {
		// What this process had not accepted may only reach the disk now, after
		// the last number that was confirmed.
		if !bytes.Equal(s.mark(checkpoint), s.marks[0]) {
			s.outside.signed(time.Now())
		}
		if err := s.settle(c.raw); err != nil {
			return err
		}
		checkpoint = c.raw
	}
	s.accept(c, checkpoint)
	return nil
}

// accept takes a durable checkpoint as current, or none.
func (s *store) accept(c cosigned, stored []byte) {
	s.marks = [2][]byte{s.mark(stored)}
	s.signedAt.Store(c.last)
	s.treeSize.Store(c.size)
	if len(c.raw) > 0 {
		s.withheld = publish(c.raw)
	}
	s.attempts = 0
}

// show lets anyone read the stored checkpoint. Storing one is not enough: its
// cosignature must not leave by the read path when it could not leave with the
// answer. A closed log publishes nothing more.
func (s *store) show() {
	if s.withheld != nil && !s.closed.Load() {
		s.published.Store(s.withheld)
	}
	s.withheld = nil
}

// load returns the stored checkpoint, and whether its marker still has to be
// written because the previous process stopped between both volumes.
func (s *store) load() (checkpoint []byte, interrupted bool, err error) {
	// The marker is the last thing that an update writes. Read first, it is
	// never newer than the state, also from another process.
	marker, err := s.evidence(installation.Marker)
	if err != nil {
		return nil, false, err
	}
	checkpoint, err = s.evidence(installation.State)
	if err != nil {
		return nil, false, err
	}
	current := s.mark(checkpoint)
	if bytes.Equal(marker, current) {
		return checkpoint, false, nil
	}
	// The predecessor must be the accepted marker. A leftover entry from an
	// earlier update can never authorize an older state.
	next, err := os.ReadFile(s.path(installation.Transition))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	if len(checkpoint) > 0 && len(next) == 2*sha256.Size && bytes.Equal(next[:sha256.Size], marker) && bytes.Equal(next[sha256.Size:], current) {
		return checkpoint, true, nil
	}
	return nil, false, fmt.Errorf("%w: guard mismatch", errIntegrity)
}

func (s *store) evidence(name string) ([]byte, error) {
	b, err := os.ReadFile(s.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: missing %s", errIntegrity, filepath.Base(name))
	}
	return b, err
}

// read is strict. A running writer never leaves an unfinished update behind.
func (s *store) read() ([]byte, error) {
	checkpoint, interrupted, err := s.load()
	if err != nil {
		return nil, err
	}
	if interrupted {
		return nil, fmt.Errorf("%w: guard mismatch", errIntegrity)
	}
	if !s.remembers(checkpoint, false) {
		return nil, errWentBack
	}
	if len(checkpoint) == 0 {
		return nil, nil
	}
	return checkpoint, nil
}

func (s *store) commit(old, next []byte) error {
	s.marks[1] = s.mark(next)
	if err := s.persist(s.path(installation.Transition), append(s.mark(old), s.mark(next)...)); err != nil {
		return err
	}
	return s.settle(next)
}

// settle writes the state again before its marker. After a failed sync the
// page cache may show data that never reached the disk.
func (s *store) settle(checkpoint []byte) error {
	if err := s.persist(s.path(installation.State), checkpoint); err != nil {
		return err
	}
	return s.persist(s.path(installation.Marker), s.mark(checkpoint))
}

// latest returns the stored checkpoint, or nil when there is none.
func (s *store) latest(ctx context.Context) ([]byte, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	// An update that waits for its retry is not evidence of anything.
	if s.breaker.kind() != healthy || s.closed.Load() {
		return nil, errUnavailable
	}
	checkpoint, err := s.read()
	if err != nil {
		s.fail(err)
	}
	return checkpoint, err
}

// update passes the accepted checkpoint to replace and stores the cosigned
// result.
func (s *store) update(ctx context.Context, replace func([]byte) ([]byte, error)) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	if s.breaker.kind() != healthy || s.closed.Load() {
		return errUnavailable
	}
	// Before the keys sign. It is asked again before the cosignature is stored.
	if err := s.outside.check(); err != nil {
		s.breaker.trip(err)
		return errUnavailable
	}
	start := time.Now()
	accepted, err := s.read()
	if err != nil {
		s.fail(err)
		return err
	}
	if err := s.checkClock(accepted, start.Unix()); err != nil {
		return err
	}
	sent := submitted(ctx)
	refresh := len(accepted) > 0 && sent.size == s.treeSize.Load()
	daily := s.daily.Load()
	if refresh && !sameTree(sent.checkpoint, accepted) {
		s.recordConflict(sent.checkpoint, accepted)
		if sent.old == sent.size {
			// The library would write both checkpoints in its messages each time.
			return ref.ErrRootMismatch
		}
	}
	if sent.guest && !s.public.Admits(start, refresh, daily) {
		return ref.ErrPushback
	}
	next, err := replace(accepted)
	if err != nil {
		return err
	}
	// Both keys have signed. Leaving now does not give the place back.
	if sent.guest {
		s.public.Count(start, refresh, daily)
	}
	c, err := s.verify(next)
	if err != nil {
		return err
	}
	if err := s.checkClock(accepted, c.first); err != nil {
		return err
	}
	// Never interrupt a commit between the state and guard writes. A fault that
	// another log found meanwhile stops this one before it.
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.breaker.kind() != healthy {
		return errUnavailable
	}
	// Asked last, because the keys may have taken long to answer.
	if err := s.outside.check(); err != nil {
		s.breaker.trip(err)
		return errUnavailable
	}
	if err := s.commit(accepted, c.raw); err != nil {
		// It may be on the disk all the same, and a recovery would find it.
		s.outside.signed(start)
		s.fail(err)
		return err
	}
	s.accept(c, c.raw)
	s.breaker.succeeded()
	if s.updated != nil {
		s.updated(start)
	}
	// What was stored stays, as when the process ends here. The cosignature does
	// not leave if the witness had to stop meanwhile.
	if !s.breaker.allow(s.outside.check, s.show) {
		return errUnavailable
	}
	return nil
}

// checkClock compares the time of a cosignature with the previous one. A
// cosignature states that this was the largest tree seen at its timestamp, so
// signing with an earlier clock would contradict it.
func (s *store) checkClock(accepted []byte, now int64) error {
	if len(accepted) == 0 || s.clockBehind(now) == 0 {
		return nil
	}
	decision, err := os.ReadFile(s.path(installation.AcceptedClock))
	if err == nil && bytes.Equal(decision, s.mark(accepted)) {
		return nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("clock decision not read", "origin", s.log, "error", err)
	}
	return errClock
}

func (s *store) clockBehind(now int64) int64 { return max(0, s.signedAt.Load()-now) }
