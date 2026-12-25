package journal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/submission"
	"kuo.run/witness/internal/tree"
)

const (
	maxWitnesses = 32
	hashBlock    = 1024 // Hashes that are read at once.
)

// checkpoint is the last one that the journal signed.
type checkpoint struct {
	Note    string
	Records mark // Where the last record of its tree ends.

	log.Checkpoint `json:"-"`
}

func readSigned(dir, verifier string) (checkpoint, error) {
	var c checkpoint
	raw, err := os.ReadFile(filepath.Join(dir, signedFile))
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	v, err := note.NewVerifier(verifier)
	if err != nil {
		return c, err
	}
	if err := decode(raw, &c); err != nil {
		return c, fmt.Errorf("%s: %w", signedFile, err)
	}
	cp, _, _, err := log.ParseCheckpoint([]byte(c.Note), v.Name(), v)
	if err != nil {
		return c, fmt.Errorf("%s: %w", signedFile, err)
	}
	c.Checkpoint = *cp
	return c, nil
}

func (c checkpoint) write(dir string) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return durable.Write(filepath.Join(dir, signedFile), raw)
}

// matches compares the stored hashes with a checkpoint.
func matches(t *tree.Tree, c checkpoint) error {
	if c.Size == 0 {
		return nil
	}
	if err := t.Grow(c.Size); err != nil {
		return fmt.Errorf("%s has less than the %d records that were signed: %w", hashesFile, c.Size, err)
	}
	root, err := t.Root(c.Size)
	if err != nil {
		return err
	}
	if !bytes.Equal(root, c.Hash) {
		return errors.New("the hashes are not those of the last signed checkpoint")
	}
	return nil
}

// leaves reads hashes from their file, some at a time. A hash never changes
// once it is there.
func leaves(f io.ReaderAt) func(uint64) ([]byte, error) {
	const width = 32
	var mu sync.Mutex
	var block []byte
	first := uint64(0)
	return func(n uint64) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if n < first || (n-first+1)*width > uint64(len(block)) {
			first = n - n%hashBlock
			fresh := make([]byte, hashBlock*width)
			read, err := f.ReadAt(fresh, int64(first*width))
			block = fresh[:read-read%width]
			if (n-first+1)*width > uint64(len(block)) {
				if err == nil {
					err = io.ErrUnexpectedEOF
				}
				return nil, err
			}
		}
		at := (n - first) * width
		return block[at : at+width : at+width], nil
	}
}

// readKey reads the private key of the log and derives the public one.
func readKey(path, name string) (note.Signer, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	text := strings.TrimSpace(string(raw))
	signer, err := note.NewSigner(text)
	if err != nil || signer.Name() != name {
		return nil, "", errors.New("the key belongs to another log or cannot be read")
	}
	// PRIVATE+KEY+name+hash+base64(type || seed), already validated.
	fields := strings.SplitN(text, "+", 5)
	key, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
	if err != nil || len(key) != 1+ed25519.SeedSize {
		return nil, "", errors.New("the log needs an Ed25519 key")
	}
	verifier, err := note.NewEd25519VerifierKey(name, ed25519.NewKeyFromSeed(key[1:]).Public().(ed25519.PublicKey))
	return signer, verifier, err
}

// VerifierKey returns the key with which witnesses and auditors verify the log.
func VerifierKey(dir string) (string, error) {
	s, err := readSettings(dir)
	if err != nil {
		return "", err
	}
	_, key, err := readKey(filepath.Join(dir, keyFile), s.Log)
	return key, err
}

// network is network.json. It can change while the journal is open.
type network struct {
	Policy    policy.Policy
	Witnesses []Witness
}

// Witness is where checkpoints are submitted.
type Witness struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Token string `json:"token,omitempty"` // Client token, when the witness asks for one.
}

// state is what the process remembers of a witness.
type state struct {
	known            uint64
	accepted, failed atomic.Uint64
	last             atomic.Int64 // Time of the last cosignature, in seconds.
	down             bool
}

func (j *Journal) readNetwork() (network, error) {
	raw, err := os.ReadFile(filepath.Join(j.dir, networkFile))
	if os.IsNotExist(err) {
		return network{}, fmt.Errorf("there are no witnesses yet, because %s is missing", networkFile)
	}
	if err != nil {
		return network{}, err
	}
	var n network
	if err := decode(raw, &n); err != nil {
		return network{}, fmt.Errorf("%s: %w", networkFile, err)
	}
	if err := n.Policy.Check(j.deployment()); err != nil {
		return network{}, fmt.Errorf("%s: %w", networkFile, err)
	}
	if n.Policy.Log != j.verifier {
		return network{}, fmt.Errorf("%s: the policy has the key of another log", networkFile)
	}
	if len(n.Witnesses) == 0 || len(n.Witnesses) > maxWitnesses {
		return network{}, fmt.Errorf("%s: expected 1 to %d witnesses", networkFile, maxWitnesses)
	}
	seen := map[string]bool{}
	for i, w := range n.Witnesses {
		if w.Name == "" || seen[w.Name] {
			return network{}, fmt.Errorf("%s: missing or repeated name %q", networkFile, w.Name)
		}
		seen[w.Name] = true
		if n.Witnesses[i].URL, err = submission.Address(j.Stage, w.URL); err != nil {
			return network{}, fmt.Errorf("%s: %s: %w", networkFile, w.Name, err)
		}
	}
	return n, nil
}

// Run signs what is new at each interval, and once more before it returns.
func (j *Journal) Run(ctx context.Context) {
	tick := time.NewTicker(time.Duration(j.Interval) * time.Second)
	defer tick.Stop()
	for {
		j.advanced.Store(time.Now().UnixNano())
		j.round(ctx)
		select {
		case <-tick.C:
		case <-ctx.Done():
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), submitTimeout)
			defer cancel()
			j.round(last)
			return
		}
	}
}

// Stalled reports that the rounds have stopped.
func (j *Journal) Stalled() bool {
	since := time.Since(time.Unix(0, j.advanced.Load()))
	return since > 3*time.Minute+3*time.Duration(j.Interval)*time.Second
}

func (j *Journal) round(ctx context.Context) {
	if err := j.sign(); err != nil {
		slog.Error("checkpoint not signed", "error", err)
	}
	n, err := j.readNetwork()
	j.complain(err)
	if err == nil {
		j.network = n
	}
	if len(j.network.Witnesses) > 0 && j.quorum.Load() < j.signed.Size {
		j.submit(ctx)
	}
}

// complain logs a fault once, until it changes.
func (j *Journal) complain(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != "" && text != j.complaint {
		slog.Warn("checkpoints wait", "reason", text)
	}
	j.complaint = text
}

// sign writes the new hashes and signs their tree. Nothing is submitted before
// the signature is stored, so a crash can never lead to another tree of the
// same size.
func (j *Journal) sign() error {
	j.mu.Lock()
	pending, end := j.pending, j.end
	now := time.Now()
	j.mu.Unlock()
	if len(pending) > 0 {
		if _, err := j.hashes.WriteAt(bytes.Join(pending, nil), int64(j.flushed)*int64(rfc6962.DefaultHasher.Size())); err != nil {
			return err
		}
		if err := j.hashes.Sync(); err != nil {
			return err
		}
		j.flushed, j.flushedAt = j.flushed+uint64(len(pending)), end
		j.mu.Lock()
		j.pending = append([][]byte(nil), j.pending[len(pending):]...)
		j.mu.Unlock()
	}
	if j.flushed == j.signed.Size {
		return nil
	}
	if err := j.tree.Grow(j.flushed); err != nil {
		return err
	}
	root, err := j.tree.Root(j.flushed)
	if err != nil {
		return err
	}
	next := checkpoint{Records: j.flushedAt, Checkpoint: log.Checkpoint{Origin: j.Log, Size: j.flushed, Hash: root}}
	signed, err := note.Sign(&note.Note{Text: string(next.Marshal())}, j.signer)
	if err != nil {
		return err
	}
	next.Note = string(signed)
	if err := next.write(j.dir); err != nil {
		return err
	}
	j.signed, j.signedAt = next, now
	return nil
}

// submit asks every witness at once, and keeps the checkpoint when it has the
// cosignatures that the policy requires.
func (j *Journal) submit(ctx context.Context) {
	replies := make([]string, len(j.network.Witnesses))
	var group sync.WaitGroup
	for i, w := range j.network.Witnesses {
		s := j.state(w)
		group.Go(func() {
			reply, err := j.client.Submit(ctx, submission.Request{
				URL: w.URL, Token: w.Token, Known: s.known, Size: j.signed.Size, Checkpoint: j.signed.Note,
				Proof: func(old uint64) ([][]byte, error) { return j.tree.Consistency(old, j.signed.Size) },
			})
			s.known = reply.Size
			if err == nil {
				if replies[i] = j.network.Policy.Cosignatures(j.deployment(), j.signed.Note, reply.Signatures); replies[i] == "" {
					err = errors.New("no cosignature from a key of the policy")
				}
			}
			s.record(w.Name, err)
		})
	}
	group.Wait()
	complete := j.signed.Note + unique(replies)
	if err := j.network.Policy.Verify(j.deployment(), []byte(complete)); err != nil {
		j.complain(fmt.Errorf("the checkpoint of %d records does not have the required cosignatures", j.signed.Size))
		return
	}
	line, err := json.Marshal(witnessedLine{j.signed.Size, complete})
	if err == nil {
		err = j.witnessed.append(time.Now(), append(line, '\n'))
	}
	if err != nil {
		slog.Error("cosignatures not stored", "error", err)
		return
	}
	j.quorum.Store(j.signed.Size)
	j.mu.Lock()
	if j.oldest = j.signedAt; j.size.Load() == j.signed.Size {
		j.oldest = time.Time{}
	}
	j.mu.Unlock()
}

// unique joins the lines without repetitions, which would make the whole
// checkpoint invalid.
func unique(replies []string) string {
	var out strings.Builder
	seen := map[string]bool{}
	for _, reply := range replies {
		for line := range strings.Lines(reply) {
			// The same key may answer behind two addresses, at two moments.
			signer := line[:min(len(line), strings.LastIndex(line, " ")+7)]
			if !seen[signer] {
				seen[signer] = true
				out.WriteString(line)
			}
		}
	}
	return out.String()
}

func (j *Journal) state(w Witness) *state {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.witnesses[w.Name] == nil {
		j.witnesses[w.Name] = &state{}
	}
	return j.witnesses[w.Name]
}

func (s *state) record(name string, err error) {
	if err == nil {
		s.accepted.Add(1)
		s.last.Store(time.Now().Unix())
		if s.down {
			slog.Info("witness signs again", "witness", name)
		}
	} else {
		s.failed.Add(1)
		if !s.down {
			slog.Warn("no cosignature", "witness", name, "error", err)
		}
	}
	s.down = err != nil
}

// witnessedLine is a checkpoint with its cosignatures.
type witnessedLine struct {
	Size uint64 `json:"size"`
	Note string `json:"note"`
}

func sizeOf(line []byte) (uint64, bool) { return numberAfter(line, `{"size":`) }

// decode reads one JSON value. A misspelled field is an error.
func decode(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data at the end")
	}
	return nil
}
