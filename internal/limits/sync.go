package limits

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/durable"
)

// Each set of limits has a directory with the start of its checksum.
var applied = regexp.MustCompile("^[0-9a-f]{16}$")

// Path is the limits file that Sync keeps below dir, for KUO_CLIENTS.
func Path(dir string) string { return filepath.Join(dir, current, limitsFile) }

// Sync brings dir to the reservations that the console exports and reports
// whether they are new. Clients keep their tokens. The limits in force change
// in one step, and only when the whole of the new ones is stored.
func Sync(d config.Deployment, export []byte, dir string) (bool, error) {
	var r Reservations
	if json.Unmarshal(export, &r) != nil || !tokenHash.MatchString(r.Policy.Checksum) {
		return false, errors.New("invalid reservations file")
	}
	name := r.Policy.Checksum[:16]
	link := filepath.Join(dir, current)
	previous, err := os.Readlink(link)
	switch {
	case os.IsNotExist(err):
	case err != nil:
		return false, err
	case previous == name:
		return false, nil
	case !filepath.IsLocal(previous):
		return false, errors.New(link + " leaves its directory")
	}
	next := filepath.Join(dir, name)
	// An earlier attempt that did not finish.
	if err := os.RemoveAll(next); err != nil {
		return false, err
	}
	tokens := ""
	if previous != "" {
		tokens = filepath.Join(dir, previous)
	}
	if _, err := Allocate(d, export, next, tokens); err != nil {
		return false, err
	}
	pending := filepath.Join(dir, ".pending")
	if err := os.Remove(pending); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if err := os.Symlink(name, pending); err != nil {
		return false, err
	}
	if err := os.Rename(pending, link); err != nil {
		return false, err
	}
	if err := durable.SyncDir(dir); err != nil {
		return false, err
	}
	return true, prune(dir, name, previous)
}

// prune keeps the limits in force and the ones before them. Directories with
// other names belong to the operator.
func prune(dir string, keep ...string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && applied.MatchString(e.Name()) && e.Name() != keep[0] && e.Name() != keep[1] {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
