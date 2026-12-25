package witness

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/testkit"
)

// soak selects the long runs. They only contact listeners created here.
func soak() bool { return os.Getenv("KUO_SOAK") == "1" }

// grow returns the submission that takes a witness from one size to the
// current one.
func grow(tree *testonly.Tree, from uint64, checkpoint string) string {
	var proof [][]byte
	if from > 0 {
		proof = testkit.Must(tree.ConsistencyProof(from, tree.Size()))
	}
	return testkit.Submission(from, proof, checkpoint)
}

func submit(server *httptest.Server, body string) (int, string, error) {
	reply, err := server.Client().Post(server.URL+"/add-checkpoint", "text/plain", strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer reply.Body.Close()
	signatures, err := io.ReadAll(reply.Body)
	return reply.StatusCode, string(signatures), err
}

// persist submits as a client does. After a late reply or a 503 it tries again,
// and a 409 tells it which size the witness has stored.
func persist(server *httptest.Server, tree *testonly.Tree, from uint64, checkpoint string) (signatures string, retries int, err error) {
	for deadline := time.Now().Add(time.Minute); ; retries++ {
		code, reply, err := submit(server, grow(tree, from, checkpoint))
		switch {
		case err == nil && code == http.StatusOK:
			return reply, retries, nil
		case time.Now().After(deadline):
			return "", retries, fmt.Errorf("HTTP %d: %w", code, err)
		case err != nil || code == http.StatusServiceUnavailable:
			time.Sleep(100 * time.Millisecond)
		case code == http.StatusConflict:
			if from, err = strconv.ParseUint(strings.TrimSpace(reply), 10, 64); err != nil {
				return "", retries, err
			}
		default:
			return "", retries, fmt.Errorf("HTTP %d: %s", code, reply)
		}
	}
}

// Stop actual listeners, drop their writer locks, and make returning
// witnesses catch up using consistency proofs from different tree sizes.
func TestRotatingOutages(t *testing.T) {
	rounds, step, interval := 12, 2, time.Duration(0)
	if soak() {
		rounds, step, interval = 1500, 75, 200*time.Millisecond
	}
	d := testkit.Config().Deployment
	log := testkit.NewLog(d.Log)
	p := policy.Policy{Log: log.Key, Threshold: 3, QuorumPostQuantum: 3, QuorumBoth: 3, Organizations: map[string][]string{}}
	type member struct {
		root    string
		witness *Witness
		server  *httptest.Server
		size    uint64
	}
	var fleet [5]member
	stop := func(m *member) {
		if m.server != nil {
			m.server.Close()
			m.server = nil
			m.witness.Close()
		}
	}
	for i := range fleet {
		m := &fleet[i]
		m.root = t.TempDir()
		name := fmt.Sprintf("campus-%d", i)
		p.Organizations[name] = testkit.Keys(t, testkit.Must(custody.CreateHybrid(d, m.root, name, log.Key)))
		defer stop(m)
	}
	tree := testonly.New(rfc6962.DefaultHasher)
	start := time.Now()
	accepted, withheld, returns, repeated := 0, 0, 0, 0
	for i := range rounds {
		time.Sleep(time.Until(start.Add(time.Duration(i) * interval)))
		tree.AppendData([]byte(fmt.Sprint(i)))
		checkpoint := log.Checkpoint(tree.Size(), tree.Hash())
		combined := checkpoint
		offline := 2
		if i%step == 0 && i != 0 && i != rounds-1 {
			offline = 3
		}
		if i == 0 || i == rounds-1 {
			offline = 0
		}
		for j := range fleet {
			m := &fleet[j]
			if (j+i/step)%len(fleet) < offline {
				stop(m)
				continue
			}
			if m.server == nil {
				m.witness = testkit.Must(Open(Options{Config: testkit.Config(), Root: m.root}))
				m.server = httptest.NewServer(m.witness)
				m.server.Client().Timeout = 5 * time.Second
				if m.size > 0 {
					returns++
				}
			}
			signatures, retries, err := persist(m.server, tree, m.size, checkpoint)
			if err != nil {
				t.Fatalf("node %d, step %d: %v", j, i, err)
			}
			repeated += retries
			combined += signatures
			m.size = tree.Size()
		}
		verified := p.Verify(d, []byte(combined)) == nil
		if verified != (offline <= 2) {
			t.Fatalf("unexpected quorum decision at %d with %d offline", i, offline)
		}
		if verified {
			accepted++
		} else {
			withheld++
		}
	}
	if returns == 0 || withheld == 0 || accepted == 0 {
		t.Fatal("missing outage or recovery")
	}
	for _, m := range fleet {
		if m.size != tree.Size() {
			t.Fatal("incomplete catch-up")
		}
	}
	t.Logf("%d checkpoints, %d accepted, %d withheld, %d restarts, %d submissions repeated, all caught up in %s", rounds, accepted, withheld, returns, repeated, time.Since(start))
}

// One minute of steady growth, with the time that a client sees.
func TestGrowingHybridLog(t *testing.T) {
	if !soak() {
		t.Skip("set KUO_SOAK=1 for the one-minute local run")
	}
	log, root, keys := install(t)
	p := hybridPolicy(log, keys)
	server := httptest.NewServer(open(t, root))
	defer server.Close()
	server.Client().Timeout = 5 * time.Second
	tree := testonly.New(rfc6962.DefaultHasher)
	var durations []time.Duration
	repeated := 0
	start := time.Now()
	for i := range 600 {
		time.Sleep(time.Until(start.Add(time.Duration(i) * 100 * time.Millisecond)))
		size := tree.Size()
		tree.AppendData([]byte(fmt.Sprint(i)))
		checkpoint := log.Checkpoint(tree.Size(), tree.Hash())
		begin := time.Now()
		signatures, retries, err := persist(server, tree, size, checkpoint)
		durations = append(durations, time.Since(begin))
		if err == nil {
			err = p.Verify(testkit.Config().Deployment, []byte(checkpoint+signatures))
		}
		if err != nil {
			t.Fatalf("checkpoint %d: %v", i+1, err)
		}
		repeated += retries
	}
	slices.Sort(durations)
	t.Logf("%d checkpoints, %d repeated, elapsed %s, p50 %s, p95 %s, p99 %s, maximum %s", len(durations), repeated, time.Since(start), durations[299], durations[569], durations[593], durations[599])
}

// Cosign the checkpoints of another log implementation with five witnesses.
// KUO_EXTERNAL_LOG names a JSON file with the verifier key of the log and its
// submissions in order. The keys and replies are written next to it, for the
// other implementation to verify.
func TestExternalLog(t *testing.T) {
	path := os.Getenv("KUO_EXTERNAL_LOG")
	if path == "" {
		t.Skip("set KUO_EXTERNAL_LOG to a file with a log key and its submissions")
	}
	var input struct {
		Log    string
		Bodies []string
		Hybrid bool
	}
	if err := json.Unmarshal(testkit.Must(os.ReadFile(path)), &input); err != nil {
		t.Fatal(err)
	}
	origin, _, _ := strings.Cut(input.Log, "+")
	d := testkit.Must(config.NewDeployment(config.Staging, origin))
	create := custody.Create
	if input.Hybrid {
		create = custody.CreateHybrid
	}
	var out []map[string]any
	for i := range 5 {
		name, root := fmt.Sprintf("dev-witness-%d", i), t.TempDir()
		key := testkit.Must(create(d, root, name, input.Log))
		w := testkit.Must(Open(Options{Config: config.Config{Deployment: d}, Root: root}))
		var lines []string
		for _, body := range input.Bodies {
			r := testkit.Post(w, body)
			if r.Code != http.StatusOK {
				t.Fatalf("status %d", r.Code)
			}
			lines = append(lines, r.Body.String())
		}
		w.Close()
		out = append(out, map[string]any{"name": name, "key": key, "lines": lines})
	}
	if err := os.WriteFile(path+".out", testkit.Must(json.Marshal(out)), 0600); err != nil {
		t.Fatal(err)
	}
}
