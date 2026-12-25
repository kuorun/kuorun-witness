// Package testkit has the disposable logs, keys and certificates that tests
// share. Nothing outside the tests imports it.
package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
)

// Must returns a value that a working test always obtains.
func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Config is a staging witness of the sample log without client limits.
func Config() config.Config {
	return config.Config{Deployment: config.Deployment{Stage: config.Staging, Log: config.SampleLog}, Listen: "127.0.0.1:8080"}
}

// Log signs checkpoints with a disposable key.
type Log struct {
	Origin string
	Key    string // Verifier key.
	signer note.Signer
}

// NewLog creates a log with the given origin.
func NewLog(origin string) *Log {
	private, public, err := note.GenerateKey(nil, origin)
	if err != nil {
		panic(err)
	}
	return &Log{origin, public, Must(note.NewSigner(private))}
}

// LogFrom creates a log that signs with an existing key.
func LogFrom(signer note.Signer, key string) *Log { return &Log{signer.Name(), key, signer} }

// Checkpoint signs a tree of any size and root, even one that does not exist.
func (l *Log) Checkpoint(size uint64, root []byte) string {
	cp := log.Checkpoint{Origin: l.Origin, Size: size, Hash: root}
	return string(Must(note.Sign(&note.Note{Text: string(cp.Marshal())}, l.signer)))
}

// List writes a list of logs that lets each of them submit perDay times.
func List(perDay int, logs ...*Log) []byte {
	list := []byte("logs/v0\n")
	for _, l := range logs {
		list = fmt.Appendf(list, "vkey %s\nqpd %d\ncontact test\n", l.Key, perDay)
	}
	return list
}

// First is the submission of a tree with one entry.
func (l *Log) First() string { return Submission(0, nil, l.Checkpoint(1, make([]byte, 32))) }

// Submission is the body of an add-checkpoint request.
func Submission(old uint64, proof [][]byte, checkpoint string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "old %d\n", old)
	for _, hash := range proof {
		fmt.Fprintln(&b, base64.StdEncoding.EncodeToString(hash))
	}
	return b.String() + "\n" + checkpoint
}

// Post submits a body to a handler.
func Post(h http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/add-checkpoint", strings.NewReader(body)))
	return r
}

// Get reads a path of a handler.
func Get(h http.Handler, path string) *httptest.ResponseRecorder {
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
	return r
}

// Keys decodes the pair of verifier keys that a hybrid installation prints.
func Keys(t *testing.T, list string) []string {
	t.Helper()
	var keys []string
	if err := json.Unmarshal([]byte(list), &keys); err != nil || len(keys) != 2 {
		t.Fatal("expected two verifier keys", err)
	}
	return keys
}

// Eventually polls a condition for a generous time.
func Eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timeout waiting for " + what)
}

// Certificates issues a pair of transport identities below dir/node and
// dir/edge. Each of them trusts only the other.
func Certificates(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"node", "edge"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		key := Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		now := time.Now()
		card := &x509.Certificate{
			SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true, IsCA: true,
		}
		for file, block := range map[string]*pem.Block{
			"cert.pem": {Type: "CERTIFICATE", Bytes: Must(x509.CreateCertificate(rand.Reader, card, card, &key.PublicKey, key))},
			"key.pem":  {Type: "PRIVATE KEY", Bytes: Must(x509.MarshalPKCS8PrivateKey(key))},
		} {
			if err := os.WriteFile(filepath.Join(path, file), pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for own, peer := range map[string]string{"node": "edge", "edge": "node"} {
		if err := os.WriteFile(filepath.Join(dir, own, "peer-ca.pem"), Must(os.ReadFile(filepath.Join(dir, peer, "cert.pem"))), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
