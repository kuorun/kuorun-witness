// Package custody creates and opens the signing keys of a witness. Keys are
// either local files or keys that never leave AWS KMS. A single installation
// cannot mix both.
package custody

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	cos "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
)

var (
	// ErrUnreachable means that the key service gave no answer. The witness
	// retries it.
	ErrUnreachable = errors.New("external signing unavailable")
	// ErrBusy means that the key service answered and asked to wait. It only
	// concerns the submission that received it.
	ErrBusy = errors.New("external signing throttled")
	// ErrMismatch means that a reply contradicts the pinned keys. It is not an
	// outage and needs an operator.
	ErrMismatch = errors.New("external signature inconsistent with pinned keys")
	// ErrClock means that the key service has another time. A cosignature with
	// a time in the future would stop the log until that time arrives.
	ErrClock = errors.New("the clock differs from the key service")
)

// Keys are the opened signing keys of an installation.
type Keys struct {
	Identity  installation.Identity
	Binding   []byte
	Verifiers []note.Verifier // The log first, then one per signer.
	Signers   []note.Signer
	// Check signs and verifies a test message with external keys. It is nil
	// for local keys.
	Check func() error
}

var witnessName = regexp.MustCompile("^[a-z0-9.-]{1,60}$")

func validIdentity(d config.Deployment, name, logKey string) bool {
	v, err := installation.LogVerifier(logKey)
	return err == nil && v.Name() == d.Log && name != d.Log && witnessName.MatchString(name)
}

// Create prepares an installation with a local Ed25519 key and returns its
// verifier key.
func Create(d config.Deployment, root, name, logKey string) (string, error) {
	if !validIdentity(d, name, logKey) {
		return "", errors.New("invalid name or log")
	}
	private, public, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return "", err
	}
	id := installation.Identity{LogKey: logKey, Public: public}
	return public, installation.Create(d, root, id, map[string][]byte{installation.Private: []byte(private)})
}

// CreateHybrid prepares an installation with local Ed25519 and ML-DSA-44 keys
// and returns both verifier keys as a JSON list.
func CreateHybrid(d config.Deployment, root, name, logKey string) (string, error) {
	if !validIdentity(d, name, logKey) {
		return "", errors.New("invalid name or log")
	}
	privateMLDSA, publicMLDSA, err := cos.GenerateMLDSAKey(name)
	if err != nil {
		return "", err
	}
	private, public, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return "", err
	}
	id := installation.Identity{LogKey: logKey, Public: public, PublicMLDSA: publicMLDSA}
	err = installation.Create(d, root, id, map[string][]byte{
		installation.Private:      []byte(private),
		installation.PrivateMLDSA: []byte(privateMLDSA),
	})
	if err != nil {
		return "", err
	}
	return VerifierKeys(id)
}

// VerifierKeys returns both verifier keys of a hybrid witness as a JSON list.
func VerifierKeys(id installation.Identity) (string, error) {
	out, err := json.Marshal([]string{id.Public, id.PublicMLDSA})
	return string(out), err
}

// Open loads the keys of an installation. The API is only used by external
// keys. Nil selects AWS KMS.
func Open(d config.Deployment, root string, api SignAPI) (*Keys, error) {
	remote, err := openKMS(d, root, api)
	if err != nil {
		return nil, err
	}
	id, err := installation.ReadIdentity(d, root)
	if err != nil {
		return nil, err
	}
	keys := &Keys{Identity: id, Binding: id.Binding(d)}
	if keys.Verifiers, err = id.Verifiers(); err != nil {
		return nil, err
	}
	if keys.Verifiers[0].Name() != d.Log {
		return nil, errors.New("wrong log")
	}
	if remote != nil {
		keys.Signers = []note.Signer{remote.edSigner, remote.mldsaSigner}
		keys.Check = remote.check
	} else if keys.Signers, err = localSigners(root, id); err != nil {
		return nil, err
	}
	if err := match(keys.Signers, keys.Verifiers); err != nil {
		return nil, err
	}
	return keys, nil
}

// match confirms that every signer belongs to its public key and that all of
// them have the same name.
func match(signers []note.Signer, verifiers []note.Verifier) error {
	if len(signers)+1 != len(verifiers) {
		return errors.New("key mismatch")
	}
	for i, signer := range signers {
		v := verifiers[i+1]
		if v.Name() != signer.Name() || v.KeyHash() != signer.KeyHash() || v.Name() != verifiers[1].Name() {
			return errors.New("key mismatch")
		}
	}
	if len(signers) == 2 && signers[0].KeyHash() == signers[1].KeyHash() {
		return errors.New("invalid dual key configuration")
	}
	return nil
}

// localSigners reads the private keys. An ML-DSA key that is missing on either
// side is an error, never a downgrade to Ed25519 alone.
func localSigners(root string, id installation.Identity) ([]note.Signer, error) {
	private, err := os.ReadFile(filepath.Join(root, installation.Private))
	if err != nil {
		return nil, err
	}
	ed, err := cos.NewSignerForCosignatureV1(string(private))
	if err != nil {
		return nil, err
	}
	private, err = os.ReadFile(filepath.Join(root, installation.PrivateMLDSA))
	if errors.Is(err, fs.ErrNotExist) && id.PublicMLDSA == "" {
		return []note.Signer{ed}, nil
	}
	if err != nil {
		return nil, err
	}
	if id.PublicMLDSA == "" {
		return nil, errors.New("missing ML-DSA verifier")
	}
	mldsa, err := cos.NewMLDSASigner(string(private))
	if err != nil {
		return nil, err
	}
	return []note.Signer{ed, mldsa}, nil
}

// CheckLocal confirms that every private key next to the public ones is there
// and belongs to them. Only their service can confirm external keys, which never
// have a private one here.
func CheckLocal(root string, id installation.Identity) error {
	if id.KMSPins != nil {
		return onlyExternal(root)
	}
	signers, err := localSigners(root, id)
	if err != nil {
		return err
	}
	verifiers, err := id.Verifiers()
	if err != nil {
		return err
	}
	return match(signers, verifiers)
}
