package witness

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	// Only spreads the polls.
	// nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/limits"
	"kuo.run/witness/internal/loglist"
)

const (
	maxLogs       = 10000
	refreshRetry  = time.Minute
	unlistedAfter = 24 * time.Hour

	unfinished = ".adding-"
)

var hashName = regexp.MustCompile("^[0-9a-f]{64}$")

func hashOrigin(origin string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(origin))) }

// followed prepares the store of a log from a list. It has its own state and
// marker, bound to its key and to the keys of the witness.
func (w *writer) followed(log loglist.Log) (*store, error) {
	v, err := installation.LogVerifier(log.Key)
	if err != nil {
		return nil, err
	}
	verifiers := append([]note.Verifier{v}, w.keys.Verifiers[1:]...)
	if v.Name() == verifiers[1].Name() {
		return nil, errors.New("the log has the name of this witness")
	}
	binding := w.keys.Identity.For(log.Key).Binding(config.Deployment{Stage: w.stage, Log: log.Origin})
	if v.Name() != log.Origin {
		binding = append(binding, "origin/v1\n"+log.Origin+"\n"...)
	}
	s := &store{
		writer:    w,
		turn:      make(chan struct{}, 1),
		log:       log.Origin,
		key:       log.Key,
		dir:       filepath.Join(installation.Logs, hashOrigin(log.Origin)),
		binding:   binding,
		verifiers: verifiers,
		entry:     log.String(),
	}
	s.daily.Store(limits.NewDaily(log.PerDay))
	return s, nil
}

// directories lists the logs learnt before, by the hash of their origin.
func (w *writer) directories() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(w.root, "guard", installation.Logs))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), unfinished) {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}

// openFollowed verifies the logs learnt before this start. A log that cannot
// be verified or read stays closed and the rest continue, as long as the main
// log can still be written on both volumes.
func (w *writer) openFollowed() error {
	abandoned, _ := filepath.Glob(filepath.Join(w.root, "guard", installation.Logs, unfinished+"*"))
	for _, dir := range abandoned {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	names, err := w.directories()
	if err != nil {
		return err
	}
	damaged := false
	for _, name := range names {
		s, err := w.pinned(name)
		if err != nil {
			// While its directory exists, no list can add this log again.
			slog.Error("log not opened", "directory", name, "error", err)
			w.unreadable++
			continue
		}
		if err := s.open(); err != nil && !s.shut(err) {
			s.closed.Store(true)
			damaged = true
			slog.Error("log closed", "origin", s.log, "error", err)
		}
		w.add(s)
	}
	if damaged {
		return w.main.restore()
	}
	return nil
}

// pinned reads the entry stored with the marker of a log.
func (w *writer) pinned(name string) (*store, error) {
	if !hashName.MatchString(name) {
		return nil, errors.New("unexpected name")
	}
	data, err := os.ReadFile(filepath.Join(w.root, "guard", installation.Logs, name, filepath.Base(installation.Entry)))
	if err != nil {
		return nil, err
	}
	log, err := loglist.ParseLog(data)
	if err != nil {
		return nil, err
	}
	if hashOrigin(log.Origin) != name {
		return nil, errors.New("entry of another log")
	}
	return w.followed(log)
}

// openListed gives the main log the allowance that it had in a list, so that its
// clients can continue before the list is read again.
func (w *writer) openListed() error {
	data, err := os.ReadFile(w.main.path(installation.Entry))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	log, err := loglist.ParseLog(data)
	if err != nil || log.Origin != w.main.log || log.Key != w.main.key {
		slog.Warn("stored entry ignored", "file", w.main.path(installation.Entry))
		return nil
	}
	w.main.entry = string(data)
	w.main.daily.Store(limits.NewDaily(log.PerDay))
	return nil
}

// errRefused is why a log of a list is not followed. Any other error is a
// failure of the volumes.
type errRefused string

func (e errRefused) Error() string { return string(e) }

// follow starts to witness a log. Its directory appears in the guard with a
// single rename, and only then does the log exist.
func (w *writer) follow(log loglist.Log) error {
	s, err := w.followed(log)
	if err != nil {
		return errRefused(err.Error())
	}
	if w.count() >= maxLogs {
		return errRefused("too many logs")
	}
	guard, state := filepath.Dir(s.path(installation.Marker)), filepath.Dir(s.path(installation.State))
	if _, err := os.Lstat(guard); !errors.Is(err, fs.ErrNotExist) {
		return errRefused("its directory exists and was not opened")
	}
	// A state without its marker is what a lost volume leaves behind. It is
	// never the start of a new log.
	info, err := os.Lstat(s.path(installation.State))
	if err == nil && info.Size() > 0 {
		return errRefused("it has a state without a marker")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, dir := range []string{filepath.Dir(guard), filepath.Dir(state), state} {
		if err := makeDir(dir); err != nil {
			return err
		}
	}
	if err := durable.Write(s.path(installation.State), nil); err != nil {
		return err
	}
	pending, err := os.MkdirTemp(filepath.Dir(guard), unfinished)
	if err != nil {
		return err
	}
	defer os.RemoveAll(pending)
	for name, data := range map[string][]byte{installation.Entry: []byte(log.String()), installation.Marker: s.mark(nil)} {
		if err := durable.Write(filepath.Join(pending, filepath.Base(name)), data); err != nil {
			return err
		}
	}
	if err := os.Rename(pending, guard); err != nil {
		return err
	}
	if err := durable.SyncDir(filepath.Dir(guard)); err != nil {
		return err
	}
	s.accept(cosigned{}, nil)
	w.add(s)
	return nil
}

func makeDir(path string) error {
	if err := os.Mkdir(path, 0700); errors.Is(err, fs.ErrExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := durable.SyncDir(filepath.Dir(path)); err != nil {
		os.Remove(path) // The next attempt creates and syncs it again.
		return err
	}
	return nil
}

// lists keeps the state of the lists for the metrics.
type lists struct {
	sources []*loglist.Source
	only    bool // Pause the logs that leave the lists.
	wake    chan struct{}
	read    atomic.Int64 // Oldest successful read of a list, or zero.
	ignored atomic.Int64 // Entries of the lists that are not followed.

	refusals refusals // Those of the last round. Only Follow uses it.
}

// refusals sums up why the logs of the lists are not followed. The same ones
// appear in every round, so they are logged when they change.
type refusals struct {
	count int
	first string
	why   errRefused
}

func (r *refusals) add(origin string, why errRefused) {
	if r.count++; r.count == 1 {
		r.first, r.why = origin, why
	}
}

// Follow reads the lists of logs until the context ends, as often as the server
// of the most frequent one asks for.
// It adds logs and applies their allowance. A log whose key changes in a list
// continues as it was, so whoever controls a list cannot replace a log. One that
// leaves the lists also continues, unless the operator chose to follow only what
// they contain. It then pauses after a day and keeps its state.
func (w *Witness) Follow(ctx context.Context) {
	if len(w.lists.sources) == 0 {
		return
	}
	for {
		wait := refreshRetry
		if w.refresh(ctx) {
			wait = w.lists.sources[0].Every
			for _, source := range w.lists.sources[1:] {
				wait = min(wait, source.Every)
			}
			wait += rand.N(wait / 10)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-w.lists.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// refresh reads every list once and reports whether all of them were read.
func (w *Witness) refresh(ctx context.Context) bool {
	complete, ignored, added := true, 0, 0
	var refusals refusals
	listed := map[*store]bool{}
	oldest := time.Now().Unix()
	defer func() {
		if added > 0 {
			slog.Info("logs added", "count", added)
		}
	}()
	for _, source := range w.lists.sources {
		if err := source.Refresh(ctx); err != nil {
			if ctx.Err() != nil {
				return false
			}
			complete = false
			slog.Warn("list of logs not read", "list", source.Name(), "error", err)
		}
		ignored += source.Skipped
		for _, log := range source.Logs {
			if ctx.Err() != nil {
				return false
			}
			if current := w.find(log.Origin); current != nil {
				if current.key != log.Key {
					ignored++
				} else if !listed[current] {
					listed[current] = true
					if current.closed.Load() {
						continue // It does not sign, and its volume may not answer.
					}
					if err := w.allow(current, log); err != nil {
						slog.Error("log not stored", "origin", log.Origin, "error", err)
						return false
					}
				}
				continue
			}
			err := w.follow(log)
			var refused errRefused
			switch {
			case err == nil:
				added++
				listed[w.find(log.Origin)] = true
			case errors.As(err, &refused):
				ignored++
				refusals.add(log.Origin, refused)
			default:
				slog.Error("log not stored", "origin", log.Origin, "error", err)
				return false
			}
		}
		if source.Read.IsZero() {
			oldest = 0
		}
		oldest = min(oldest, source.Read.Unix())
	}
	if complete {
		w.pauseUnlisted(listed, time.Now())
	}
	if refusals != w.lists.refusals {
		w.lists.refusals = refusals
		if refusals.count > 0 {
			slog.Warn("logs not followed", "count", refusals.count, "first", refusals.first, "error", refusals.why)
		}
	}
	w.lists.read.Store(max(0, oldest))
	w.lists.ignored.Store(int64(ignored))
	return complete
}

// allow applies the daily allowance that a list gives to a log and stores it for
// the next start. The main log has one while it is in a list, and then its
// signature is enough, as for the rest.
func (w *Witness) allow(s *store, log loglist.Log) error {
	if s == w.main && w.open {
		return nil
	}
	if daily := s.daily.Load(); daily != nil {
		w.public.Resize(daily, log.PerDay)
	} else {
		s.daily.Store(limits.NewDaily(log.PerDay))
	}
	entry := log.String()
	if s.entry == entry {
		return nil
	}
	if err := durable.Write(s.path(installation.Entry), []byte(entry)); err != nil {
		return err
	}
	s.entry = entry
	return nil
}

// pauseUnlisted stops signing for the logs that have been missing from every
// list for a day, and continues with those that are back. The main log then
// needs a client token again.
func (w *Witness) pauseUnlisted(listed map[*store]bool, now time.Time) {
	for _, s := range w.all() {
		switch {
		case listed[s] || !w.lists.only && s != w.main:
			s.missing = time.Time{}
			s.unlisted.Store(false)
		case s.missing.IsZero():
			s.missing = now
		case now.Sub(s.missing) < unlistedAfter:
		case s == w.main:
			if err := os.Remove(s.path(installation.Entry)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				slog.Error("log still open without a token", "origin", s.log, "error", err)
				continue
			}
			s.daily.Store(nil)
			s.entry = ""
		case !s.unlisted.Swap(true):
			slog.Info("log paused", "origin", s.log, "reason", "not in any list")
		}
	}
}

func (w *Witness) writeLogMetrics(out io.Writer) {
	logs, closed, unlisted := w.all(), w.unreadable, 0
	for _, s := range logs {
		if s.closed.Load() {
			closed++
		}
		if s.unlisted.Load() {
			unlisted++
		}
	}
	fmt.Fprintf(out, "kuorun_logs %d\nkuorun_logs_closed %d\nkuorun_logs_unlisted %d\n", len(logs), closed, unlisted)
	if len(w.lists.sources) > 0 {
		fmt.Fprintf(out, "kuorun_log_list_read_seconds %d\nkuorun_log_list_ignored %d\n", w.lists.read.Load(), w.lists.ignored.Load())
	}
}
