// Package journal keeps a private log of what a program does, and has its
// checkpoints cosigned by witnesses. The content never leaves the host. Later
// it can prove that one record existed at a given time and has not changed.
//
//	journal.json  stage, name of the log and settings
//	key           private key of the log
//	token         what a program shows to add records
//	network.json  witnesses and the policy that says how many must sign
//	records/      one file of JSON lines for each day
//	hashes        hash of each record, 32 bytes, also of the removed ones
//	signed        last checkpoint that the journal signed
//	witnessed/    checkpoints with the cosignatures of the policy
package journal

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/submission"
	"kuo.run/witness/internal/tree"
)

const (
	settingsFile  = "journal.json"
	keyFile       = "key"
	tokenFile     = "token"
	networkFile   = "network.json"
	lockFile      = "lock"
	recordsDir    = "records"
	hashesFile    = "hashes"
	signedFile    = "signed"
	witnessedDir  = "witnessed"
	saltSize      = 16
	maxBatch      = 256 // Records that share one write.
	submitTimeout = 10 * time.Second
	maxInterval   = 3600
)

// settings is journal.json.
type settings struct {
	Stage string
	Log   string
	// Interval is the time between two checkpoints, in seconds.
	Interval int
	// Omit has the names whose values are never stored.
	Omit []string
}

func (s settings) deployment() config.Deployment {
	return config.Deployment{Stage: s.Stage, Log: s.Log}
}

// record is one line of the log. The salt makes its hash useless to guess the
// content, because the proof of a record shows the hash of its neighbour.
type record struct {
	Index uint64          `json:"index"`
	Time  string          `json:"time"`
	Salt  string          `json:"salt"`
	Event json.RawMessage `json:"event"`
}

const recordTime = "2006-01-02T15:04:05.000Z"

// line is the only way to write a record.
func (r record) line() []byte {
	event := r.Event
	r.Event = nil
	line, err := json.Marshal(r)
	if err != nil {
		panic(err) // A number and two texts.
	}
	// The event is added as it is. Marshal would write it again.
	return append(append(line[:len(line)-len("null}")], event...), '}')
}

// Create makes the directory of a new journal and returns the verifier key of
// its log. It never touches an existing one.
func Create(dir string, d config.Deployment) (string, error) {
	private, public, err := note.GenerateKey(rand.Reader, d.Log)
	if err != nil {
		return "", err
	}
	text, err := json.MarshalIndent(settings{d.Stage, d.Log, 60, commonSecrets}, "", "\t")
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	for _, name := range []string{recordsDir, witnessedDir} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return "", err
		}
	}
	// The settings are last. Without them there is no journal.
	for _, f := range []struct{ name, text string }{
		{keyFile, private + "\n"}, {tokenFile, rand.Text() + "\n"}, {hashesFile, ""}, {lockFile, ""}, {settingsFile, string(text) + "\n"},
	} {
		if err := durable.Write(filepath.Join(dir, f.name), []byte(f.text)); err != nil {
			return "", err
		}
	}
	return public, durable.SyncDir(filepath.Dir(filepath.Clean(dir)))
}

func readSettings(dir string) (settings, error) {
	var s settings
	raw, err := os.ReadFile(filepath.Join(dir, settingsFile))
	if err != nil {
		return s, err
	}
	if err := decode(raw, &s); err != nil {
		return s, fmt.Errorf("%s: %w", settingsFile, err)
	}
	if d, err := config.NewDeployment(s.Stage, s.Log); err != nil || d != s.deployment() {
		return s, fmt.Errorf("%s: invalid Stage or Log", settingsFile)
	}
	if s.Interval < 1 || s.Interval > maxInterval {
		return s, fmt.Errorf("%s: Interval has 1 to %d seconds", settingsFile, maxInterval)
	}
	return s, nil
}

// Journal is open for a single process.
type Journal struct {
	settings
	dir      string
	omit     map[string]bool
	token    string
	signer   note.Signer
	verifier string
	client   *submission.Client
	lock     *os.File

	queue   chan *addition
	closing chan struct{}
	done    chan struct{}

	records days
	size    atomic.Uint64 // Records that are on the disk.
	failing atomic.Bool   // The last write failed.
	quorum  atomic.Uint64 // Size of the last checkpoint with its quorum.

	advanced atomic.Int64 // Start of the last round, in nanoseconds.

	mu      sync.Mutex
	pending [][]byte  // Hashes of the records that hashes does not have yet.
	end     mark      // Where the last of them ends.
	oldest  time.Time // When the first record without its quorum was added.

	witnesses map[string]*state

	// Only the rounds use the rest.
	hashes    *os.File
	flushed   uint64 // Records in hashes.
	flushedAt mark   // Where the last of them ends.
	tree      *tree.Tree
	signed    checkpoint
	signedAt  time.Time // When its records were counted.
	witnessed days
	network   network
	complaint string
}

type addition struct {
	event  []byte
	result chan result
}

type result struct {
	Receipt
	err error
}

// Receipt identifies a record.
type Receipt struct {
	Index uint64 `json:"index"`
	Hash  string `json:"hash"` // RFC 6962 leaf hash in base64.
}

// Open continues a journal where it was.
func Open(dir string) (*Journal, error) {
	s, err := readSettings(dir)
	if err != nil {
		return nil, err
	}
	j := &Journal{
		settings: s, dir: dir, omit: omission(s.Omit),
		client:    submission.NewClient(submitTimeout),
		queue:     make(chan *addition, maxBatch),
		closing:   make(chan struct{}),
		done:      make(chan struct{}),
		records:   days{dir: filepath.Join(dir, recordsDir)},
		witnessed: days{dir: filepath.Join(dir, witnessedDir)},
		witnesses: map[string]*state{},
	}
	if err := j.load(); err != nil {
		j.release()
		return nil, err
	}
	go j.write()
	return j, nil
}

func (j *Journal) release() {
	for _, f := range []*os.File{j.hashes, j.lock} {
		if f != nil {
			f.Close()
		}
	}
	j.records.close()
	j.witnessed.close()
}

func (j *Journal) load() error {
	path := func(name string) string { return filepath.Join(j.dir, name) }
	var err error
	if j.lock, err = os.Open(path(lockFile)); err != nil {
		return err
	}
	if err := syscall.Flock(int(j.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another process has this journal open")
	}
	durable.Discard(j.dir)
	if j.signer, j.verifier, err = readKey(path(keyFile), j.Log); err != nil {
		return err
	}
	token, err := os.ReadFile(path(tokenFile))
	if err != nil {
		return err
	}
	if j.token = strings.TrimSpace(string(token)); len(j.token) < 16 {
		return errors.New("the token has less than 16 characters")
	}
	if j.signed, err = readSigned(j.dir, j.verifier); err != nil {
		return err
	}
	if j.hashes, err = os.OpenFile(path(hashesFile), os.O_RDWR, 0600); err != nil {
		return err
	}
	// Everything up to the last signature must be as it was signed.
	size := j.signed.Size
	j.tree = tree.New(leaves(j.hashes))
	if err := matches(j.tree, j.signed); err != nil {
		return err
	}
	if err := j.hashes.Truncate(int64(size) * int64(rfc6962.DefaultHasher.Size())); err != nil {
		return err
	}
	j.flushed, j.flushedAt = size, j.signed.Records
	if err := j.readSince(size); err != nil {
		return err
	}
	return j.readWitnessed()
}

// readSince reads the records that came after the last signature.
func (j *Journal) readSince(size uint64) error {
	from := j.signed.Records
	if _, err := os.Stat(filepath.Join(j.records.dir, from.Day)); from.Day != "" && os.IsNotExist(err) {
		// The day was removed. If it is not over, its file begins again.
		from.End = 0
		j.signed.Records, j.flushedAt = from, from
		if err := j.signed.write(j.dir); err != nil {
			return err
		}
	}
	next := size
	left, err := j.records.resume(from, func(line []byte) bool {
		if index, ok := indexOf(line); !ok || index != next {
			return false
		}
		j.pending = append(j.pending, rfc6962.DefaultHasher.HashLeaf(line))
		next++
		return true
	})
	if left {
		slog.Warn("a write that did not end was set aside", "directory", recordsDir)
	}
	j.size.Store(next)
	j.end = j.records.at()
	return err
}

func (j *Journal) readWitnessed() error {
	day, err := j.witnessed.last()
	if err != nil {
		return err
	}
	size := uint64(0)
	_, err = j.witnessed.resume(mark{Day: day}, func(line []byte) bool {
		n, ok := sizeOf(line)
		if ok {
			size = n
		}
		return ok
	})
	j.quorum.Store(size)
	if size < j.size.Load() {
		j.oldest = time.Now()
	}
	return err
}

// indexOf reads the number of a record.
func indexOf(line []byte) (uint64, bool) { return numberAfter(line, `{"index":`) }

func numberAfter(line []byte, prefix string) (uint64, bool) {
	rest, ok := strings.CutPrefix(string(line[:min(len(line), 40)]), prefix)
	if !ok {
		return 0, false
	}
	digits, _, ok := strings.Cut(rest, ",")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	return n, err == nil && json.Valid(line)
}

// Add stores an event and returns once it is on the disk.
func (j *Journal) Add(ctx context.Context, event []byte) (Receipt, error) {
	prepared, err := prepare(event, j.omit)
	if err != nil {
		return Receipt{}, invalidEvent{err}
	}
	a := &addition{prepared, make(chan result, 1)}
	select {
	case j.queue <- a:
	case <-j.closing:
		return Receipt{}, errClosed
	case <-ctx.Done():
		return Receipt{}, ctx.Err()
	}
	select {
	case r := <-a.result:
		return r.Receipt, r.err
	case <-j.done:
		return Receipt{}, errClosed
	}
}

var errClosed = errors.New("the journal is closed")

// invalidEvent is an error of whoever adds the event.
type invalidEvent struct{ error }

// write stores the events in the order of the queue. Those that arrive during
// a write share the next one.
func (j *Journal) write() {
	defer close(j.done)
	for {
		var batch []*addition
		select {
		case a := <-j.queue:
			batch = append(batch, a)
		case <-j.closing:
			return
		}
		for more := true; more && len(batch) < maxBatch; {
			select {
			case a := <-j.queue:
				batch = append(batch, a)
			default:
				more = false
			}
		}
		j.store(batch)
	}
}

func (j *Journal) store(batch []*addition) {
	var lines []byte
	now, next := time.Now().UTC(), j.size.Load()
	receipts, hashes := make([]Receipt, len(batch)), make([][]byte, len(batch))
	for i, a := range batch {
		salt := make([]byte, saltSize)
		rand.Read(salt)
		line := record{next + uint64(i), now.Format(recordTime), base64.RawURLEncoding.EncodeToString(salt), a.event}.line()
		hashes[i] = rfc6962.DefaultHasher.HashLeaf(line)
		receipts[i] = Receipt{next + uint64(i), base64.StdEncoding.EncodeToString(hashes[i])}
		lines = append(append(lines, line...), '\n')
	}
	err := j.records.append(now, lines)
	if failed := err != nil; j.failing.Swap(failed) != failed {
		if failed {
			slog.Error("records not stored", "error", err)
		} else {
			slog.Info("records are stored again")
		}
	}
	if err == nil {
		j.mu.Lock()
		j.pending, j.end = append(j.pending, hashes...), j.records.at()
		if j.oldest.IsZero() {
			j.oldest = now
		}
		j.mu.Unlock()
		j.size.Store(next + uint64(len(batch)))
	}
	for i, a := range batch {
		a.result <- result{receipts[i], err}
	}
}

// Close ends the process of the journal. Run must have returned.
func (j *Journal) Close() {
	close(j.closing)
	<-j.done
	j.release()
}
