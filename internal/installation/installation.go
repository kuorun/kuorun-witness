// Package installation describes the directory of one witness.
//
//	keys/   log key, public keys and either private keys or KMS pins
//	state/  the last accepted checkpoint
//	guard/  the marker that detects a state restored from a backup
//
// Below state/logs and guard/logs there is one directory for each log that the
// witness learnt from a list. They all share the keys.
//
// State and guard belong on volumes that are never restored together.
package installation

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	cos "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/durable"
)

// Files of an installation, relative to its root.
const (
	LogKey        = "keys/log"
	Public        = "keys/public"
	Private       = "keys/private"
	PublicMLDSA   = "keys/pq-public"
	PrivateMLDSA  = "keys/pq-private"
	KMSPins       = "keys/kms.json"
	State         = "state/latest"
	Lock          = "guard/lock"
	Marker        = "guard/head"
	Transition    = "guard/next"
	AcceptedClock = "guard/clock"
	Maintenance   = "guard/maintenance"
	Counter       = "guard/counter" // The same number is kept outside the host.
	Conflicts     = "guard/conflicts"

	// Logs holds one directory for each log learnt from a list, on both
	// volumes. Its name is the SHA-256 of the origin. Inside are the files
	// above, without the ones shared by the whole installation, and these.
	Logs  = "logs"
	Entry = "guard/log"   // Entry of the list.
	Ended = "guard/ended" // Present when the operator no longer follows it.
)

// Identity is the public side of an installation.
type Identity struct {
	LogKey, Public, PublicMLDSA string
	KMSPins                     []byte
}

// ReadIdentity loads the public files below keys/ and checks that they belong
// to the log of this deployment.
func ReadIdentity(d config.Deployment, root string) (Identity, error) {
	var id Identity
	logKey, err := os.ReadFile(filepath.Join(root, LogKey))
	if err != nil || !strings.HasPrefix(string(logKey), d.Log+"+") {
		return id, errors.New("wrong origin")
	}
	public, err := os.ReadFile(filepath.Join(root, Public))
	if err != nil {
		return id, err
	}
	mldsa, err := os.ReadFile(filepath.Join(root, PublicMLDSA))
	if err != nil && !os.IsNotExist(err) {
		return id, err
	}
	pins, err := os.ReadFile(filepath.Join(root, KMSPins))
	if err != nil && !os.IsNotExist(err) {
		return id, err
	}
	return Identity{string(logKey), string(public), string(mldsa), pins}, nil
}

// Binding is part of every marker. A marker written by another witness, for
// another log or in another stage never matches, and losing one of the two
// public keys is fatal instead of a silent change of profile.
func (id Identity) Binding(d config.Deployment) []byte {
	var b strings.Builder
	if d.Stage == config.Production {
		b.WriteString("production\n")
	}
	b.WriteString(id.LogKey + "\n" + id.Public + "\n")
	if id.PublicMLDSA != "" {
		b.WriteString(id.PublicMLDSA + "\n")
	}
	if id.KMSPins != nil {
		sum := sha256.Sum256(id.KMSPins)
		b.WriteString("kms/v1\n" + string(sum[:]))
	}
	return []byte(b.String())
}

// For returns the identity with which the same witness follows another log.
func (id Identity) For(logKey string) Identity {
	id.LogKey = logKey
	return id
}

// LogVerifier reads the verifier key of a log. Logs sign with Ed25519 or with
// ML-DSA-44.
func LogVerifier(key string) (note.Verifier, error) {
	if v, err := cos.NewMLDSAVerifier(key); err == nil {
		return v, nil
	}
	return note.NewVerifier(key)
}

// Verifiers returns the log key followed by the cosignature keys.
func (id Identity) Verifiers() ([]note.Verifier, error) {
	log, err := LogVerifier(id.LogKey)
	if err != nil {
		return nil, err
	}
	ed, err := cos.NewVerifierForCosignatureV1(id.Public)
	if err != nil {
		return nil, err
	}
	verifiers := []note.Verifier{log, ed}
	if id.PublicMLDSA != "" {
		mldsa, err := cos.NewMLDSAVerifier(id.PublicMLDSA)
		if err != nil {
			return nil, err
		}
		verifiers = append(verifiers, mldsa)
	}
	return verifiers, nil
}

// KeyBytes returns the raw public key of a verifier key, without its name,
// hash and type.
func KeyBytes(verifierKey string) ([]byte, error) {
	parts := strings.SplitN(verifierKey, "+", 3)
	raw, err := base64.StdEncoding.DecodeString(parts[len(parts)-1])
	if err != nil || len(parts) != 3 || len(raw) < 2 {
		return nil, errors.New("invalid verifier key")
	}
	return raw[1:], nil
}

// DecodeKey decodes canonical base64 of an exact size.
func DecodeKey(s string, size int) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != size || base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("invalid key")
	}
	return b, nil
}

// Mark ties a checkpoint to the keys of the installation that accepted it.
// The first marker of an installation covers an empty checkpoint.
func Mark(binding, checkpoint []byte) []byte {
	h := sha256.New()
	h.Write(binding)
	h.Write(checkpoint)
	return h.Sum(nil)
}

// Create writes a new installation. It refuses to replace any existing file.
func Create(d config.Deployment, root string, id Identity, private map[string][]byte) error {
	files := id.files()
	for name, data := range private {
		files[name] = data
	}
	for _, dir := range []string{"guard", "state", "keys"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			return err
		}
	}
	for _, name := range []string{Lock, State, Marker} {
		if err := reserve(filepath.Join(root, name)); err != nil {
			return err
		}
	}
	for name := range files {
		if err := reserve(filepath.Join(root, name)); err != nil {
			return err
		}
	}
	files[Marker] = Mark(id.Binding(d), nil)
	for name, data := range files {
		if err := durable.Write(filepath.Join(root, name), data); err != nil {
			return err
		}
	}
	return nil
}

func (id Identity) files() map[string][]byte {
	files := map[string][]byte{LogKey: []byte(id.LogKey), Public: []byte(id.Public)}
	if id.PublicMLDSA != "" {
		files[PublicMLDSA] = []byte(id.PublicMLDSA)
	}
	if id.KMSPins != nil {
		files[KMSPins] = id.KMSPins
	}
	return files
}

// CreateKeys writes keys/ again next to a state and a guard that already
// belong to the identity, and touches neither of them. The directory appears
// complete with a single rename and never replaces a file.
func CreateKeys(root string, id Identity) error {
	keys, pending := filepath.Join(root, "keys"), filepath.Join(root, ".keys")
	if err := os.Remove(keys); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keys already exist: %w", err)
	}
	if err := os.RemoveAll(pending); err != nil {
		return err
	}
	if err := os.Mkdir(pending, 0700); err != nil {
		return err
	}
	for name, data := range id.files() {
		if err := durable.Write(filepath.Join(pending, filepath.Base(name)), data); err != nil {
			return err
		}
	}
	if err := os.Rename(pending, keys); err != nil {
		return err
	}
	return durable.SyncDir(root)
}

func reserve(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return f.Close()
}
