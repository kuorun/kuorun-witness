// Package observer keeps an independent chain of the checkpoints of a log. It
// has a pinned public policy and no signing credentials.
//
// The local directory is append-only by convention. Retention needs an
// external immutable copy, and HEAD is a replaceable pointer, not a trust
// anchor.
package observer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/policy"
)

const (
	head       = "HEAD"
	maxRecord  = 2 << 20
	maxHashes  = 63 // An RFC 6962 consistency proof is never longer.
	recordSkew = 300
)

// Record is one observation. Its identifier is the SHA-256 of its JSON, so
// fields and their order are part of the stored format.
type Record struct {
	Policy   string
	Previous string
	Observed int64
	Size     uint64
	Note     []byte
	Proof    [][]byte
}

var recordID = regexp.MustCompile("^[0-9a-f]{64}$")

// Observer follows one log below a directory.
type Observer struct {
	deployment config.Deployment
	policy     policy.Policy
	policyID   string
	dir        string
}

// New reads a policy. Unlike other clients, an observer must name its stage.
func New(d config.Deployment, rawPolicy []byte, dir string) (*Observer, error) {
	p, err := policy.Parse(rawPolicy)
	if err != nil || p.Stage != d.Stage {
		return nil, errors.New("invalid observer policy")
	}
	o := &Observer{deployment: d, policy: p, dir: dir}
	canonical, err := json.Marshal(o.policy)
	if err != nil {
		return nil, err
	}
	o.policyID = identifier(canonical)
	return o, nil
}

func identifier(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// ReadLimited reads a file that must not exceed a size.
func ReadLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read bounded input")
	}
	return b, nil
}

// inspect verifies a checkpoint against the policy at the time it was seen.
func (o *Observer) inspect(raw []byte, at time.Time) (*log.Checkpoint, error) {
	if o.policy.VerifyAt(o.deployment, raw, at) != nil {
		return nil, errors.New("checkpoint does not satisfy observer policy")
	}
	v, err := installation.LogVerifier(o.policy.Log)
	if err != nil {
		return nil, err
	}
	cp, _, _, err := log.ParseCheckpoint(raw, o.deployment.Log, v)
	if err != nil || cp.Size == 0 {
		return nil, errors.New("expected a signed non-empty checkpoint")
	}
	return cp, nil
}

// Head returns the last record and its identifier.
func (o *Observer) Head() (Record, string, error) {
	id, err := ReadLimited(filepath.Join(o.dir, head), sha256.Size*2)
	if err != nil || !recordID.Match(id) {
		return Record{}, "", errors.New("missing or invalid observer head")
	}
	record, err := o.read(string(id))
	return record, string(id), err
}

func (o *Observer) path(id string) string { return filepath.Join(o.dir, id+".json") }

func (o *Observer) read(id string) (Record, error) {
	var record Record
	if !recordID.MatchString(id) {
		return record, errors.New("invalid observation identifier")
	}
	raw, err := ReadLimited(o.path(id), maxRecord)
	if err != nil || identifier(raw) != id || json.Unmarshal(raw, &record) != nil ||
		record.Policy != o.policyID || record.Observed > time.Now().Unix()+recordSkew {
		return record, errors.New("archive or policy mismatch")
	}
	cp, err := o.inspect(record.Note, time.Unix(record.Observed, 0))
	if err != nil || cp.Size != record.Size {
		return record, errors.New("invalid archived checkpoint")
	}
	return record, nil
}

// Audit replays the chain back to its first observation and returns its
// length. The expected head comes from an independent copy: a consistent but
// older directory must never select the history being checked.
func (o *Observer) Audit(expected string) (int, error) {
	current, id, err := o.Head()
	if err != nil {
		return 0, err
	}
	if id != expected {
		return 0, errors.New("archive differs from external reference")
	}
	count := 1
	for current.Previous != "" {
		previous, err := o.read(current.Previous)
		if err != nil {
			return 0, err
		}
		if err := o.checkStep(previous, current); err != nil {
			return 0, err
		}
		current = previous
		count++
	}
	if len(current.Proof) != 0 {
		return 0, errors.New("invalid initial observation")
	}
	return count, nil
}

func (o *Observer) checkStep(previous, current Record) error {
	discontinuous := errors.New("discontinuous archive")
	old, err := o.inspect(previous.Note, time.Unix(previous.Observed, 0))
	if err != nil {
		return discontinuous
	}
	next, err := o.inspect(current.Note, time.Unix(current.Observed, 0))
	if err != nil || old.Size >= next.Size || len(current.Proof) > maxHashes ||
		proof.VerifyConsistency(rfc6962.DefaultHasher, old.Size, next.Size, current.Proof, old.Hash, next.Hash) != nil {
		return discontinuous
	}
	return nil
}

// Start records the first checkpoint in a new directory. The operator must
// have validated it through another channel.
func (o *Observer) Start(checkpoint []byte) (string, error) {
	now := time.Now()
	cp, err := o.inspect(checkpoint, now)
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(o.dir, 0700); err != nil {
		return "", err
	}
	dir, err := o.lock()
	if err != nil {
		return "", err
	}
	defer dir.Close()
	return o.append(dir, Record{Policy: o.policyID, Observed: now.Unix(), Size: cp.Size, Note: checkpoint})
}

// Observe records a checkpoint that is consistent with the last one. The same
// tree returns the existing record.
func (o *Observer) Observe(checkpoint []byte, hashes [][]byte) (string, error) {
	now := time.Now()
	cp, err := o.inspect(checkpoint, now)
	if err != nil {
		return "", err
	}
	if len(hashes) > maxHashes {
		return "", errors.New("too many proof elements")
	}
	for _, hash := range hashes {
		if len(hash) != sha256.Size {
			return "", errors.New("invalid proof element")
		}
	}
	dir, err := o.lock()
	if err != nil {
		return "", err
	}
	defer dir.Close()
	last, id, err := o.Head()
	if err != nil {
		return "", err
	}
	previous, err := o.inspect(last.Note, time.Unix(last.Observed, 0))
	if err != nil {
		return "", err
	}
	if cp.Size < last.Size {
		return "", errors.New("observer refuses rollback")
	}
	if cp.Size == last.Size {
		if len(hashes) > 0 || !bytes.Equal(previous.Hash, cp.Hash) {
			return "", errors.New("conflicting head or redundant proof")
		}
		return id, nil
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, last.Size, cp.Size, hashes, previous.Hash, cp.Hash); err != nil {
		return "", errors.New("consistency proof required or invalid")
	}
	return o.append(dir, Record{Policy: o.policyID, Previous: id, Observed: now.Unix(), Size: cp.Size, Note: checkpoint, Proof: hashes})
}

// lock serializes the processes that append to the directory.
func (o *Observer) lock() (*os.File, error) {
	dir, err := os.Open(o.dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// append links a synced temporary file, which never replaces an earlier
// observation, and then moves the head.
func (o *Observer) append(dir *os.File, record Record) (string, error) {
	raw, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	id := identifier(raw)
	f, err := os.CreateTemp(o.dir, ".observing-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if closing := f.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return "", err
	}
	if err := os.Link(f.Name(), o.path(id)); err != nil {
		existing, readErr := ReadLimited(o.path(id), maxRecord)
		if !os.IsExist(err) || readErr != nil || !bytes.Equal(existing, raw) {
			return "", err
		}
	}
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return id, durable.Write(filepath.Join(o.dir, head), []byte(id))
}
