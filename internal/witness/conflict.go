package witness

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
)

// What the witness keeps of its main log and of each of the others, which can
// be thousands.
const (
	maxConflicts       = 16
	maxListedConflicts = 4
)

// conflict proves that a log showed two histories: both checkpoints have the
// same size, different roots and the signature of the log. The witness refuses
// the second one and keeps the pair, because its client may never report it.
// Neither has other signatures than those of the log and of this witness.
type conflict struct {
	Seen                  int64
	Accepted, Conflicting string
}

func (s *store) recordConflict(conflicting, accepted []byte) {
	s.conflicts.Add(1)
	text, _, ok := bytes.Cut(conflicting, []byte("\n\n"))
	if !ok {
		return
	}
	id := sha256.Sum256(text)
	prefix, room := "", maxConflicts
	if s != s.main {
		prefix, room = hashOrigin(s.log)[:16]+"-", maxListedConflicts
	}
	path := filepath.Join(s.root, installation.Conflicts, fmt.Sprintf("%s%x.json", prefix, id[:16]))
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	// No log can take the room of another one, nor fill the messages.
	stored, _ := filepath.Glob(filepath.Join(filepath.Dir(path), prefix+strings.Repeat("?", 32)+".json"))
	if len(stored) >= room {
		return
	}
	slog.Error("log presented two histories", "origin", s.log, "size", s.treeSize.Load(), "evidence", filepath.Base(path))
	data, err := json.Marshal(conflict{time.Now().Unix(), string(accepted), string(conflicting)})
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0700)
	}
	if err == nil {
		err = durable.Write(path, data)
	}
	if err != nil {
		slog.Error("conflict evidence not stored", "error", err)
	}
}

// ConflictFiles counts the stored records of contradictory log histories.
func ConflictFiles(root string) int {
	files, _ := filepath.Glob(filepath.Join(root, installation.Conflicts, "*.json"))
	return len(files)
}
