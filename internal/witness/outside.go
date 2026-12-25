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
	"sync/atomic"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/counter"
	"kuo.run/witness/internal/installation"
)

// countEvery is how often the outside counter advances while there are new
// cosignatures. Volumes restored to a moment within the last interval cannot be
// told from the last ones.
var countEvery = time.Minute

// countWait is what the place outside has to answer.
const countWait = 10 * time.Second

// outside is the counter that shows whether the volumes are the last ones. Its
// methods do nothing without one.
type outside struct {
	*counter.Counter
	// since is the time of the first cosignature that the number does not cover
	// yet, or zero.
	since atomic.Int64
}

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

// signed notes that the number does not cover the last cosignature.
func (o *outside) signed(at time.Time) {
	if o != nil {
		o.since.CompareAndSwap(0, at.Unix())
	}
}

// advance covers the cosignatures made until now.
func (o *outside) advance(ctx context.Context) error {
	since := o.since.Swap(0)
	if since == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, countWait)
	defer cancel()
	err := o.Advance(ctx)
	if err != nil {
		o.since.Store(since)
	}
	return continuity(err)
}

func (o *outside) writeMetrics(out io.Writer, now time.Time) {
	if o == nil {
		return
	}
	var behind int64
	if since := o.since.Load(); since > 0 {
		behind = max(0, now.Unix()-since)
	}
	fmt.Fprintf(out, "kuorun_counter_behind_seconds %d\n", behind)
}

// advanceCounter moves the outside counter until the context ends. A place that does
// not answer does not stop the witness, because it only matters at the next
// start. A number that belongs to other volumes does: another copy of this
// witness is running.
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
