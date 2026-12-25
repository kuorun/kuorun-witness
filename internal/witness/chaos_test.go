package witness

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/counter"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// growingLog is a client that only believes what it can verify.
type growingLog struct {
	*testkit.Log
	tree   *testonly.Tree
	trust  policy.Policy
	known  uint64 // Size that the witness reported.
	signed uint64 // Largest tree with its cosignatures.
}

func (l *growingLog) send(t *testing.T, w *Witness) int {
	t.Helper()
	checkpoint := l.Checkpoint(l.tree.Size(), l.tree.Hash())
	var proof [][]byte
	if l.known > 0 {
		proof = testkit.Must(l.tree.ConsistencyProof(l.known, l.tree.Size()))
	}
	r := testkit.Post(w, testkit.Submission(l.known, proof, checkpoint))
	switch r.Code {
	case 200:
		d := config.Deployment{Stage: config.Staging, Log: l.Origin}
		if err := l.trust.Verify(d, []byte(checkpoint+r.Body.String())); err != nil {
			t.Fatal("unverifiable signature", err)
		}
		l.known, l.signed = l.tree.Size(), l.tree.Size()
	case 409:
		var size uint64
		if _, err := fmt.Sscanf(r.Body.String(), "%d\n", &size); err != nil {
			t.Fatal(err)
		}
		if size < l.signed || size > l.tree.Size() {
			t.Fatalf("%s went back to %d after signing %d", l.Origin, size, l.signed)
		}
		l.known = size
	case 503:
		if strings.Contains(r.Body.String(), "—") || r.Header().Get("Retry-After") == "" {
			t.Fatal("answer during a fault")
		}
	default:
		t.Fatal("unexpected status", r.Code)
	}
	return r.Code
}

// Every fault at once and in any order, with restarts in between. No signature
// may be lost or contradicted, and once the faults end every log continues
// without help.
func TestRandomFaults(t *testing.T) {
	// A slow machine needs more than some milliseconds for each cosignature.
	duration, allowance := 3*time.Second, 250*time.Millisecond
	if os.Getenv("KUO_SOAK") == "1" {
		duration, allowance = 5*time.Minute, 8*time.Millisecond
	}
	interval, limit, answer := countEvery, countLimit, countWait
	countEvery, countLimit = 2*time.Millisecond, allowance
	defer func() { countEvery, countLimit, countWait = interval, limit, answer }()
	d := testkit.Config().Deployment
	remote, bucket, root := testkit.NewKMS(t), testkit.NewS3(), t.TempDir()
	logs := make([]*growingLog, 6)
	main := testkit.NewLog(config.SampleLog)
	keys := testkit.Keys(t, testkit.Must(custody.CreateKMS(d, root, "atlas", main.Key, remote.Pins, remote.Client)))
	followed := make([]*testkit.Log, 0, len(logs)-1)
	for i := range logs {
		log := main
		if i > 0 {
			log = testkit.NewLog(fmt.Sprintf("example.org/log/%d", i))
			followed = append(followed, log)
		}
		logs[i] = &growingLog{
			Log: log, tree: testonly.New(rfc6962.DefaultHasher),
			trust: policy.Policy{Log: log.Key, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1, Organizations: map[string][]string{"atlas": keys}},
		}
		logs[i].tree.AppendData([]byte("first"))
	}
	cfg := testkit.Config()
	cfg.LogLists, cfg.RPM, cfg.PublicRPM, cfg.PublicMain = filepath.Join(t.TempDir(), "logs"), "100000", "100000", true
	write(t, cfg.LogLists, testkit.List(1_000_000, followed...))

	var broken atomic.Pointer[string] // File that cannot be written.
	var late atomic.Bool              // The write fails after it is visible.
	var stop func()                   // Ends the work in the background.
	begin := func() *Witness {
		countWait = answer // A start needs its answer.
		w := testkit.Must(Open(Options{Config: cfg, Root: root, KMS: remote.Client, Outside: counter.Bucket(bucket.Client, "example-bucket", "atlas")}))
		w.persist = func(path string, data []byte) error {
			name := broken.Load()
			if name == nil || !strings.HasSuffix(path, *name) {
				return durable.Write(path, data)
			}
			if late.Load() {
				return errors.Join(durable.Write(path, data), syscall.EIO)
			}
			return syscall.ENOSPC
		}
		w.refresh(context.Background())
		countWait = 20 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		ended := make(chan struct{})
		go func() { defer close(ended); w.advanceCounter(ctx) }()
		stop = func() { cancel(); <-ended }
		return w
	}
	repair := func(w *Witness) {
		broken.Store(nil)
		remote.Error.Store(nil)
		remote.Down.Store(false)
		remote.Behind.Store(0)
		bucket.Down.Store(false)
		bucket.ReadOnly.Store(false)
		bucket.Deaf.Store(false)
		bucket.Silent.Store(false)
		if err := Resume(d, root); err != nil && w.breaker.kind() == healthy {
			t.Fatal(err)
		}
	}
	w := begin()
	defer func() { stop(); w.Close() }()
	var signatures, refusals, restarts int
	var uncovered uint64 // Stops because the counter did not advance.
	faults := []func(){
		func() { broken.Store(&[]string{"next", "latest", "head"}[rand.IntN(3)]); late.Store(rand.IntN(2) == 0) },
		func() { remote.Down.Store(true) },
		func() { remote.Error.Store(&[]string{"ThrottlingException", "AccessDeniedException"}[rand.IntN(2)]) },
		func() { remote.Behind.Store(int64(rand.IntN(7200) - 3600)) },
		func() {
			[]*atomic.Bool{&bucket.Down, &bucket.ReadOnly, &bucket.Deaf, &bucket.Silent}[rand.IntN(4)].Store(true)
		},
		func() {
			if err := Drain(root); err != nil {
				t.Fatal(err)
			}
		},
	}
	for end := time.Now().Add(duration); time.Now().Before(end) || signatures == 0 || refusals == 0; {
		switch n := rand.IntN(100); {
		case n < 6:
			faults[rand.IntN(len(faults))]()
		case n < 18:
			repair(w)
		case n < 19:
			// What the last update left on the disk is all that remains.
			repair(w)
			stop()
			w.Close()
			uncovered += w.breaker.totals[counterFault]
			w = begin()
			restarts++
		}
		// Do not wait for the delay of each fault.
		w.breaker.mu.Lock()
		w.breaker.retry = time.Time{}
		w.breaker.mu.Unlock()
		// Several clients at a time, each one with its own log.
		var wg sync.WaitGroup
		codes := make([]int, len(logs))
		for i, l := range logs {
			wg.Add(1)
			go func() { defer wg.Done(); codes[i] = l.send(t, w) }()
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
		for i, code := range codes {
			if code == 200 {
				signatures++
				logs[i].tree.AppendData([]byte(fmt.Sprint(logs[i].tree.Size())))
			} else if code == 503 {
				refusals++
			}
		}
		if kind := w.breaker.kind(); kind == integrityFault {
			t.Fatal("a fault passed for altered evidence")
		}
	}
	repair(w)
	testkit.Eventually(t, "recovery", func() bool {
		w.breaker.mu.Lock()
		w.breaker.retry = time.Time{}
		w.breaker.mu.Unlock()
		return testkit.Get(w, "/readyz").Code == 204
	})
	for _, l := range logs {
		testkit.Eventually(t, l.Origin, func() bool { return l.send(t, w) == 200 })
	}
	t.Logf("%d signatures verified, %d submissions refused, %d restarts, %d numbers outside, %d stops without them", signatures, refusals, restarts, bucket.Writes.Load(), uncovered+w.breaker.totals[counterFault])
}
