package witness

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/counter"
	"kuo.run/witness/internal/installation"
)

// countEvery is how often the outside counter advances while there are new
// cosignatures. Volumes restored to a moment after its last advance cannot be
// told from the last ones.
var countEvery = time.Minute

// countLimit is how long the witness signs from the start of the first update
// that no confirmed number covers. It bounds what such a restore can hide when
// the place outside does not answer. Several intervals fit in it, so that a short
// failure stops nobody.
var countLimit = 5 * time.Minute

// countWait is what the place outside has to answer.
var countWait = 10 * time.Second

// outside is the counter that shows whether the volumes are the last ones. Its
// methods do nothing without one.
type outside struct {
	*counter.Counter
	mu sync.Mutex
	// since is when the first update that no confirmed number covers began, or
	// zero. A number that is still travelling covers nothing, so it only changes
	// with the answer.
	since time.Time
	// later is the same for the updates stored since the number that travels was
	// chosen, which cannot cover them.
	later time.Time
}

// errUncovered stops the witness until the number advances.
var errUncovered = errors.New("the outside counter has not advanced for too long")

// openOutside prepares the counter that the configuration names. An installation
// that has one does not open without it, because a host restored as a whole can
// come back with older settings too.
func openOutside(cfg config.Config, root string, id installation.Identity, place counter.Place) (*outside, error) {
	path := filepath.Join(root, installation.Counter)
	if place == nil {
		switch cfg.Counter {
		case config.NoCounter:
			return nil, nil
		case "":
			used, err := counter.Used(path)
			if err == nil && used {
				err = errors.New("this witness has an outside counter, set KUO_COUNTER")
			}
			return nil, err
		}
		var err error
		if place, err = counter.Open(cfg.Counter, counterName(cfg.Deployment, id)); err != nil {
			return nil, err
		}
	}
	return &outside{Counter: counter.New(place, path)}, nil
}

// counterName is different for every witness, so that several can share a place.
func counterName(d config.Deployment, id installation.Identity) string {
	name, _, _ := strings.Cut(id.Public, "+")
	sum := sha256.Sum256(id.Binding(d))
	return fmt.Sprintf("%s-%x", name, sum[:8])
}

func (o *outside) start() error {
	if o == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), countWait)
	defer cancel()
	return continuity(o.Start(ctx))
}

// continuity turns a number of other volumes into evidence that does not match.
func continuity(err error) error {
	if errors.Is(err, counter.ErrBehind) {
		return fmt.Errorf("%w: %w", errIntegrity, err)
	}
	return err
}

// signed notes that the number does not cover a stored cosignature. It has the
// time when its update began, which is not later than its timestamp.
func (o *outside) signed(began time.Time) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.since = earliest(o.since, began)
	o.later = earliest(o.later, began)
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// depart reports whether there is something to cover. What is stored from here
// on is not in the number that leaves now.
func (o *outside) depart() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.later = time.Time{}
	return !o.since.IsZero()
}

// arrived notes that the number that left last is confirmed.
func (o *outside) arrived() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.since = o.later
}

// behind is how long ago the first cosignature without cover was made. A clock
// that goes back does not shorten it, nor does a host that was suspended.
func (o *outside) behind(now time.Time) time.Duration {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.since.IsZero() {
		return 0
	}
	return max(0, now.Sub(o.since), now.Round(0).Sub(o.since.Round(0)))
}

// check refuses to sign when the number has not advanced in time.
func (o *outside) check() error {
	if o.behind(time.Now()) < countLimit {
		return nil
	}
	return errUncovered
}

// advance covers the cosignatures made until now.
func (o *outside) advance(ctx context.Context) error {
	if !o.depart() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, countWait)
	defer cancel()
	if err := o.Advance(ctx); err != nil {
		return continuity(err)
	}
	o.arrived()
	return nil
}

func (o *outside) writeMetrics(out io.Writer, now time.Time) {
	if o == nil {
		return
	}
	fmt.Fprintf(out, "kuorun_counter_behind_seconds %d\n", int64(o.behind(now).Seconds()))
}

// advanceCounter moves the outside counter until the context ends. A number that
// belongs to other volumes stops the witness, because another copy of it is
// running. A place that does not answer stops it only after countLimit.
func (w *Witness) advanceCounter(ctx context.Context) {
	if w.outside == nil {
		return
	}
	tick := time.NewTicker(countEvery)
	defer tick.Stop()
	said := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		err := w.outside.advance(ctx)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errIntegrity) {
			w.breaker.trip(err)
			return
		}
		if err == nil {
			said = ""
		} else if err.Error() != said {
			said = err.Error()
			slog.Error("outside counter not advanced", "error", err)
		}
	}
}

// CheckCounter compares the outside counter with the guard and changes nothing.
// It returns zero when the witness does not use one.
func CheckCounter(cfg config.Config, root string) (uint64, error) {
	id, err := installation.ReadIdentity(cfg.Deployment, root)
	if err != nil {
		return 0, err
	}
	o, err := openOutside(cfg, root, id, nil)
	if o == nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), countWait)
	defer cancel()
	return o.Check(ctx)
}

// RenewCounter creates the outside counter again after the place outside lost
// it. The operator must have checked that the volumes are the last ones, because
// nothing else can show it. Nil selects the place of the configuration.
func RenewCounter(cfg config.Config, root string, place counter.Place) error {
	w, err := installed(cfg.Deployment, root)
	if err != nil {
		return err
	}
	o, err := openOutside(cfg, root, w.keys.Identity, place)
	if err != nil {
		return err
	}
	if o == nil {
		return errors.New("set KUO_COUNTER")
	}
	lock, err := takeLock(root)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("the guard volume is blank")
	} else if err != nil {
		return errors.New("stop the witness first")
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), countWait)
	defer cancel()
	return o.Renew(ctx)
}
