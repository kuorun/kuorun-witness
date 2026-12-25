// Package witness cosigns the checkpoints of one or more logs. For each log it
// keeps the largest tree it has signed on two volumes and never signs an older
// or a different one, whatever is interrupted, restored or altered in between.
package witness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	ref "github.com/transparency-dev/witness/witness"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/admission"
	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/counter"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/limits"
	"kuo.run/witness/internal/loglist"
	"kuo.run/witness/internal/transport"
)

// Options select the installation to open.
type Options struct {
	Config config.Config
	Root   string
	// Recovery is a checkpoint kept elsewhere that the state must match. It is
	// set after restoring the state volume.
	Recovery string
	// KMS replaces AWS KMS.
	KMS custody.SignAPI
	// Outside replaces the place that Config names for the outside counter.
	Outside counter.Place
}

// Witness is the running writer of an installation. It serves the C2SP
// tlog-witness protocol, its probes and its metrics.
type Witness struct {
	http.Handler
	*writer
	quota *limits.Quota
	link  *transport.Link
	lists lists
	reads bool // Anyone may read the last checkpoints.
	open  bool // The main log needs no client token.
	probe *prober
}

// Open verifies the installation and takes its writer lock. Close releases it.
func Open(o Options) (*Witness, error) {
	w := &Witness{reads: o.Config.Reads, open: o.Config.PublicMain}
	gate, err := admission.New(o.Config.Inflight)
	if err != nil {
		return nil, err
	}
	if w.quota, err = limits.Load(o.Config); err != nil {
		return nil, err
	}
	if err := w.quota.MatchInstallation(o.Root); err != nil {
		return nil, err
	}
	w.quota.SetShare(gate.Share())
	if w.lists.sources, err = loglist.Sources(o.Config.Stage, o.Config.LogLists); err != nil {
		return nil, err
	}
	w.lists.only = o.Config.ListedOnly
	w.lists.wake = make(chan struct{}, 1)
	switch {
	case o.Config.TLS != "":
		w.link, err = transport.OpenPublic(o.Config.TLS)
	case o.Config.MTLS != "":
		w.link, err = transport.Open(o.Config.MTLS)
	}
	if err != nil {
		return nil, err
	}
	if w.link != nil {
		gate.Expiry = w.link.Expiry
	}
	keys, err := custody.Open(o.Config.Deployment, o.Root, o.KMS)
	if err != nil {
		return nil, err
	}
	w.writer = newWriter(o.Config.Deployment, o.Root, keys)
	if w.outside, err = openOutside(o.Config, o.Root, keys.Identity, o.Outside); err != nil {
		return nil, err
	}
	w.public = w.quota.Public()
	w.main.recovery = o.Recovery
	signers := keys.Signers
	if keys.Check != nil {
		signers = make([]note.Signer, len(keys.Signers))
		for i, signer := range keys.Signers {
			signers[i] = watchedSigner{signer, &w.breaker}
		}
	}
	protocol, err := ref.New(context.Background(), ref.Opts{
		Persistence: w.writer,
		Signers:     signers,
		VerifierForLog: func(_ context.Context, origin string) (note.Verifier, bool, error) {
			s := w.find(origin)
			if s == nil {
				return nil, false, nil
			}
			return s.verifiers[0], true, nil
		},
	})
	if err != nil {
		return nil, err
	}
	if len(w.lists.sources) > 0 && !w.open {
		if err := w.openListed(); err != nil {
			w.Close()
			return nil, err
		}
	}
	if keys.Check != nil {
		if err := keys.Check(); err != nil {
			w.Close()
			return nil, err
		}
	}

	// A restart does not make the last cosignature older.
	var last, failed atomic.Int64
	var signing admission.Histogram
	for _, s := range w.all() {
		last.Store(max(last.Load(), s.signedAt.Load()))
	}
	w.quota.Logs = func() int { return len(w.all()) }
	w.updated = func(began time.Time) {
		now := time.Now()
		w.quota.Observe(now, now.Sub(began))
		w.outside.signed(began)
		last.Store(now.Unix())
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-checkpoint", ref.NewAddCheckpointHandler(func(ctx context.Context, old uint64, checkpoint []byte, proof [][]byte) ([]byte, uint64, error) {
		start := time.Now()
		sent, err := w.precheck(ctx, old, checkpoint, proof)
		if err != nil {
			return nil, 0, err
		}
		signatures, size, err := protocol.Update(context.WithValue(ctx, submissionKey{}, sent), old, sent.checkpoint, proof)
		if err != nil {
			if !refusal(err) {
				failed.Add(1)
			}
			return nil, size, err
		}
		signing.Record(time.Since(start))
		return signatures, size, nil
	}))
	if w.reads {
		mux.HandleFunc("GET /{log}/checkpoint", w.servePublic)
	}
	mux.HandleFunc("GET /metrics", func(r http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(r, "kuorun_last_success_seconds %d\nkuorun_errors_total %d\n", last.Load(), failed.Load())
		signing.Write(r, "kuorun_signing_seconds")
		w.writeLogMetrics(r)
		w.outside.writeMetrics(r, time.Now())
		io.WriteString(r, w.quota.Metrics())
	})
	w.probe = &prober{ask: w.main.health}
	gate.Ready = func(context.Context) bool { return w.probe.state(0) == ready }
	gate.Known = w.quota.Known
	gate.Wait = w.wait
	gate.Revision = w.quota.Revision
	gate.Metrics = w.writeHealth
	w.Handler = gate.Wrap(w.quota.Wrap(mux))
	return w, nil
}

// submission is what the state needs to know about a request. The protocol
// library does not hand it on.
type submission struct {
	checkpoint []byte // Only with the signature of the log.
	old, size  uint64
	guest      bool // Without a client token.
}

type submissionKey struct{}

func submitted(ctx context.Context) submission {
	sent, _ := ctx.Value(submissionKey{}).(submission)
	return sent
}

// precheck refuses what the protocol library accepts or reports less
// precisely. Extension lines would be signed without anyone here reading them,
// and some clients reject checkpoints that carry them. Signatures of others are
// ignored, and dropped here, because they would take the room of ours.
func (w *Witness) precheck(ctx context.Context, old uint64, checkpoint []byte, proof [][]byte) (submission, error) {
	sent := submission{old: old, guest: limits.WithoutToken(ctx)}
	text, _, ok := bytes.Cut(checkpoint, []byte("\n\n"))
	lines := strings.Split(string(text), "\n")
	if !ok || bytes.Count(checkpoint, []byte("\n\n")) != 1 || len(lines) != 3 {
		return sent, ref.ErrInvalidCheckpoint
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return sent, ref.ErrInvalidCheckpoint
	}
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size {
		return sent, ref.ErrInvalidCheckpoint
	}
	sent.size = size
	s := w.find(lines[0])
	// Clients of the main log need their token even if others do not, unless the
	// operator opens it or a list has it.
	if s == nil || s.ended() || s.unlisted.Load() || s == w.main && sent.guest && w.quota.HasClients() && !w.open && s.daily.Load() == nil {
		return sent, ref.ErrUnknownLog
	}
	if sent.checkpoint, err = signedOnly(checkpoint, s.verifiers[0]); err != nil {
		return sent, err
	}
	if s.signedAt.Load() == 0 && !s.closed.Load() {
		if old != 0 {
			return sent, ref.ErrCheckpointStale
		}
		if len(proof) > 0 {
			return sent, ref.ErrInvalidProof
		}
	}
	return sent, nil
}

// refusal reports whether the protocol answers a submission with an error. It
// is not a fault of the witness, and anybody can cause it.
func refusal(err error) bool {
	for _, answer := range []error{
		ref.ErrBadRequest, ref.ErrNoValidSignature, ref.ErrUnknownLog, ref.ErrCheckpointStale,
		ref.ErrInvalidProof, ref.ErrRootMismatch, ref.ErrPushback, context.Canceled,
	} {
		if errors.Is(err, answer) {
			return true
		}
	}
	return false
}

// signedOnly verifies the signature of the log and returns the checkpoint with
// no other one.
func signedOnly(checkpoint []byte, log note.Verifier) ([]byte, error) {
	n, err := note.Open(checkpoint, note.VerifierList(log))
	if err != nil {
		var invalid *note.InvalidSignatureError
		var unverified *note.UnverifiedNoteError
		if errors.As(err, &invalid) || errors.As(err, &unverified) {
			return nil, ref.ErrNoValidSignature
		}
		return nil, ref.ErrInvalidCheckpoint
	}
	n.UnverifiedSigs = nil
	return note.Sign(n)
}

// Close waits for what is being written and then releases the writer lock. The
// witness never writes again. When the volumes do not answer in time the lock
// stays, and only the end of the process releases it.
func (w *Witness) Close() error {
	w.closing.Lock()
	defer w.closing.Unlock()
	if w.lock == nil {
		return nil
	}
	for end := time.Now().Add(closeWait); !w.updates.TryLock(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			return errors.New("the volumes are still in use")
		}
	}
	err := w.lock.Close()
	w.lock = nil
	return err
}

// Link returns the certificates of the main listener, or nil without them.
func (w *Witness) Link() *transport.Link { return w.link }

// Run reads the lists of logs and advances the outside counter until the
// context ends.
func (w *Witness) Run(ctx context.Context) {
	done := make(chan struct{})
	go func() { defer close(done); w.advanceCounter(ctx) }()
	w.Follow(ctx)
	<-done
}

// Stalled reports an operation that has blocked the state for too long. A
// supervisor may restart the process.
func (w *Witness) Stalled() bool { return w.stalled() }

// Changed reports a new limits file, which Reload can then apply.
func (w *Witness) Changed() bool { return w.quota.Changed() }

// Reload applies new limits and certificates. Nothing changes unless both are
// valid. It also reads the lists of logs again, without waiting for them.
func (w *Witness) Reload() error {
	if w.link != nil {
		if err := w.link.Check(); err != nil {
			return err
		}
	}
	if err := w.quota.Reload(func(next *limits.Quota) error { return next.MatchInstallation(w.root) }); err != nil {
		return err
	}
	select {
	case w.lists.wake <- struct{}{}:
	default:
	}
	if w.link != nil {
		return w.link.Reload()
	}
	return nil
}
