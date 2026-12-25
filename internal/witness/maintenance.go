package witness

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
)

// Drain stops admissions of a running or future process. The flag is stored
// with the guard, outside the backup set, so a restart never resumes service
// on its own.
func Drain(root string) error {
	if _, err := os.Stat(filepath.Join(root, installation.Lock)); err != nil {
		return err
	}
	return durable.Write(filepath.Join(root, installation.Maintenance), []byte("paused\n"))
}

// Resume admits work again once the state and its marker match.
func Resume(d config.Deployment, root string) error {
	if err := Match(d, root); err != nil {
		return err
	}
	path := filepath.Join(root, installation.Maintenance)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return durable.SyncDir(filepath.Dir(path))
}

// Paused reports whether the witness may not sign because of maintenance. In
// doubt it may not.
func Paused(root string) bool {
	paused, err := drained(root)
	return paused || err != nil
}

// drained reports whether an operator stopped admissions. A volume that does
// not answer is a fault, and not a decision of anyone.
func drained(root string) (bool, error) {
	_, err := os.Lstat(filepath.Join(root, installation.Maintenance))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Match confirms that an installation belongs to the deployment and that the
// state of its main log is the one its marker names. It does not take the
// writer lock, so it accepts the update that a running writer may be
// completing.
func Match(d config.Deployment, root string) error {
	w, err := installed(d, root)
	if err != nil {
		return err
	}
	_, _, err = w.main.load()
	return err
}

// RejoinKMS prepares a new host that has received the two original volumes of a
// witness with keys in AWS KMS. It writes only the public files below keys/,
// once the marker shows that both volumes belong to these keys, this log and
// this stage and that the state is the last one. Nil selects AWS KMS.
func RejoinKMS(d config.Deployment, root, name, logKey string, pins []byte, api custody.SignAPI) (string, error) {
	id, err := custody.IdentityKMS(d, name, logKey, pins, api)
	if err != nil {
		return "", err
	}
	w, err := dormant(d, root, id)
	if err != nil {
		return "", err
	}
	lock, err := takeLock(root)
	if errors.Is(err, fs.ErrNotExist) {
		return "", errors.New("the guard volume is blank")
	} else if err != nil {
		return "", errors.New("the witness is running")
	}
	defer lock.Close()
	if status := w.main.examine(); status.Err != nil {
		return "", status.Err
	}
	if err := installation.CreateKeys(root, id); err != nil {
		return "", err
	}
	return custody.VerifierKeys(id)
}

// AcceptClock records an operator decision after the system clock moved back.
// It is bound to the current checkpoints and stops applying to a log as soon
// as the witness signs it again.
func AcceptClock(d config.Deployment, root string) error {
	w, err := installed(d, root)
	if err != nil {
		return err
	}
	accepted, err := w.main.acceptClock()
	if err != nil {
		return err
	}
	err = w.eachFollowed(func(s *store, err error) error {
		if err != nil {
			return nil // It is closed, so it does not sign.
		}
		done, err := s.acceptClock()
		accepted = accepted || done
		return err
	})
	if err == nil && !accepted {
		err = errors.New("the witness has not signed yet")
	}
	return err
}

// acceptClock reports whether there was a cosignature to accept.
func (s *store) acceptClock() (bool, error) {
	checkpoint, interrupted, err := s.load()
	switch {
	case s != s.main && errors.Is(err, errIntegrity):
		return false, nil
	case err != nil:
		return false, err
	case interrupted:
		return false, errors.New("start the witness once before accepting its clock")
	case len(checkpoint) == 0:
		return false, nil
	}
	return true, durable.Write(s.path(installation.AcceptedClock), s.mark(checkpoint))
}

// Unfollow stops following a log learnt from a list. Its state and its marker
// stay, so a list can never bring it back with an empty history.
func Unfollow(d config.Deployment, root, origin string) error {
	s, err := learnt(d, root, origin)
	if err != nil {
		return err
	}
	return durable.Write(s.path(installation.Ended), []byte("ended\n"))
}

// Follow continues with a log after Unfollow, from the last checkpoint that
// the witness signed.
func Follow(d config.Deployment, root, origin string) error {
	s, err := learnt(d, root, origin)
	if err != nil {
		return err
	}
	if _, _, err := s.load(); err != nil {
		return err
	}
	path := s.path(installation.Ended)
	if err := os.Remove(path); errors.Is(err, fs.ErrNotExist) {
		return errors.New("the witness already follows this log")
	} else if err != nil {
		return err
	}
	return durable.SyncDir(filepath.Dir(path))
}

// learnt returns a log that the witness took from a list.
func learnt(d config.Deployment, root, origin string) (*store, error) {
	w, err := installed(d, root)
	if err != nil {
		return nil, err
	}
	s, err := w.pinned(hashOrigin(origin))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("the witness never followed this log from a list")
	}
	return s, err
}

// installed returns the writer of an installation without opening it.
func installed(d config.Deployment, root string) (*writer, error) {
	id, err := installation.ReadIdentity(d, root)
	if err != nil {
		return nil, err
	}
	return dormant(d, root, id)
}

func dormant(d config.Deployment, root string, id installation.Identity) (*writer, error) {
	verifiers, err := id.Verifiers()
	if err != nil {
		return nil, err
	}
	return newWriter(d, root, &custody.Keys{Identity: id, Binding: id.Binding(d), Verifiers: verifiers}), nil
}

// Status is what the state of a log shows.
type Status struct {
	Origin string
	// Interrupted means that the next start will complete an update.
	Interrupted bool
	Size        uint64
	Signed      time.Time // Zero before the first checkpoint.
	// Behind is how far the system clock is behind the last cosignature.
	Behind time.Duration
	// Ended means that the operator no longer follows the log.
	Ended bool
	Err   error
}

// Examine verifies the state of the main log without opening or changing the
// installation.
func Examine(d config.Deployment, root string) (Status, error) {
	w, err := installed(d, root)
	if err != nil {
		return Status{}, err
	}
	status := w.main.examine()
	return status, status.Err
}

// ExamineFollowed does the same with the logs learnt from lists.
func ExamineFollowed(d config.Deployment, root string) ([]Status, error) {
	w, err := installed(d, root)
	if err != nil {
		return nil, err
	}
	var logs []Status
	err = w.eachFollowed(func(s *store, err error) error {
		if err != nil {
			logs = append(logs, Status{Err: err})
		} else {
			logs = append(logs, s.examine())
		}
		return nil
	})
	return logs, err
}

func (s *store) examine() Status {
	status := Status{Origin: s.log, Ended: s.ended()}
	checkpoint, interrupted, err := s.load()
	status.Interrupted, status.Err = interrupted, err
	if err != nil || len(checkpoint) == 0 {
		return status
	}
	c, err := s.verify(checkpoint)
	if err != nil {
		status.Err = err
		return status
	}
	status.Size, status.Signed = c.size, time.Unix(c.last, 0)
	status.Behind = max(0, time.Until(status.Signed)).Round(time.Second)
	return status
}

// eachFollowed visits the logs from lists in the order of their directories. A
// log that cannot be read is nil and has an error.
func (w *writer) eachFollowed(visit func(*store, error) error) error {
	names, err := w.directories()
	if err != nil {
		return err
	}
	for _, name := range names {
		s, err := w.pinned(name)
		if err != nil {
			err = fmt.Errorf("%s: %w", name, err)
		}
		if err := visit(s, err); err != nil {
			return err
		}
	}
	return nil
}
