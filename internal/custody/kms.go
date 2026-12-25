package custody

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"filippo.io/mldsa"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	cos "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/cloud"
	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
)

// Pins are chosen by the operator: two regional, immutable key identifiers and
// the raw public keys they must answer for. Public keys are never taken from
// the key service, and a missing key never falls back to a local one.
type Pins struct {
	Stage, EdARN, PQARN, EdPublic, PQPublic string
}

// SignAPI is the only KMS operation that a witness needs.
type SignAPI interface {
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
}

// keyARN captures the region and the account of a key.
var keyARN = regexp.MustCompile("^arn:aws:kms:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):key/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

func newKMS(region string) (SignAPI, error) {
	cfg, err := cloud.AWS(region)
	if err != nil {
		return nil, errors.New("KMS configuration unavailable")
	}
	return kms.NewFromConfig(cfg, func(o *kms.Options) { o.BaseEndpoint = nil }), nil
}

// remoteKey implements crypto.Signer. It verifies every reply before using it.
type remoteKey struct {
	api       SignAPI
	arn       string
	algorithm types.SigningAlgorithmSpec
	public    crypto.PublicKey
}

// maxSkew leaves room for a slow reply. A synchronized clock differs by much
// less.
const maxSkew = time.Minute

func (k remoteKey) Public() crypto.PublicKey { return k.public }

func (k remoteKey) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	reply, err := k.api.Sign(ctx, &kms.SignInput{KeyId: &k.arn, Message: msg, MessageType: types.MessageTypeRaw, SigningAlgorithm: k.algorithm})
	if err != nil {
		return nil, refusal(k.algorithm, err)
	}
	if reply == nil || aws.ToString(reply.KeyId) != k.arn || reply.SigningAlgorithm != k.algorithm {
		return nil, ErrMismatch
	}
	switch public := k.public.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(public, msg, reply.Signature) {
			return nil, ErrMismatch
		}
	case *mldsa.PublicKey:
		if mldsa.Verify(public, msg, reply.Signature, nil) != nil {
			return nil, ErrMismatch
		}
	default:
		return nil, ErrMismatch
	}
	if skew, ok := middleware.GetAttemptSkew(reply.ResultMetadata); ok && skew.Abs() > maxSkew {
		return nil, fmt.Errorf("%w by %s", ErrClock, skew.Abs().Round(time.Second))
	}
	return reply.Signature, nil
}

// refusal names what the key service answered. Its message can contain the
// identity of the host, so only the code is kept.
func refusal(algorithm types.SigningAlgorithmSpec, err error) error {
	var answer smithy.APIError
	if !errors.As(err, &answer) {
		return fmt.Errorf("%w: %s: no answer", ErrUnreachable, algorithm)
	}
	kind := ErrUnreachable
	if _, throttled := retry.DefaultThrottleErrorCodes[answer.ErrorCode()]; throttled {
		kind = ErrBusy
	}
	return fmt.Errorf("%w: %s: %s", kind, algorithm, answer.ErrorCode())
}

// remoteCosigner writes C2SP cosignature/v1 signatures with a remote Ed25519
// key.
type remoteCosigner struct {
	note.Verifier
	key remoteKey
}

func (s remoteCosigner) Sign(msg []byte) ([]byte, error) {
	timestamp := uint64(time.Now().Unix())
	sig, err := s.key.Sign(nil, fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", timestamp, msg), nil)
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint64(nil, timestamp), sig...), nil
}

// remotePair is a hybrid identity whose keys stay in KMS.
type remotePair struct {
	d                     config.Deployment
	pins                  []byte // Always written in the same way.
	ed, mldsa             remoteKey
	public, publicMLDSA   string
	edSigner, mldsaSigner note.Signer
}

func newRemotePair(d config.Deployment, name string, raw []byte, api SignAPI) (*remotePair, error) {
	var pins Pins
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&pins) != nil || dec.Decode(new(any)) != io.EOF || pins.Stage != d.Stage || pins.EdARN == pins.PQARN {
		return nil, errors.New("invalid KMS pins")
	}
	home, other := keyARN.FindStringSubmatch(pins.EdARN), keyARN.FindStringSubmatch(pins.PQARN)
	if home == nil || other == nil || !slices.Equal(home[1:], other[1:]) {
		return nil, errors.New("the KMS keys need a complete ARN in the same region and account")
	}
	ed, err := installation.DecodeKey(pins.EdPublic, ed25519.PublicKeySize)
	if err != nil {
		return nil, errors.New("invalid KMS pins")
	}
	pq, err := installation.DecodeKey(pins.PQPublic, mldsa.MLDSA44().PublicKeySize())
	if err != nil {
		return nil, errors.New("invalid KMS pins")
	}
	pqKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pq)
	if err != nil {
		return nil, err
	}
	if api == nil {
		if api, err = newKMS(home[1]); err != nil {
			return nil, err
		}
	}
	written, err := json.Marshal(pins)
	if err != nil {
		return nil, err
	}
	pair := &remotePair{
		d:     d,
		pins:  written,
		ed:    remoteKey{api, pins.EdARN, types.SigningAlgorithmSpecEd25519Sha512, ed25519.PublicKey(ed)},
		mldsa: remoteKey{api, pins.PQARN, types.SigningAlgorithmSpecMlDsaShake256, pqKey},
	}
	if pair.public, err = note.NewEd25519VerifierKey(name, ed); err != nil {
		return nil, err
	}
	v, err := cos.NewVerifierForCosignatureV1(pair.public)
	if err != nil {
		return nil, err
	}
	pair.edSigner = remoteCosigner{v, pair.ed}
	if pair.mldsaSigner, err = cos.NewMLDSASignerFromCrypto(name, pair.mldsa); err != nil {
		return nil, err
	}
	// Signature type 6, as in the C2SP verifier key format.
	pair.publicMLDSA = fmt.Sprintf("%s+%08x+%s", name, pair.mldsaSigner.KeyHash(), base64.StdEncoding.EncodeToString(append([]byte{6}, pq...)))
	if v, err := cos.NewMLDSAVerifier(pair.publicMLDSA); err != nil || v.KeyHash() != pair.mldsaSigner.KeyHash() || v.KeyHash() == pair.edSigner.KeyHash() {
		return nil, ErrMismatch
	}
	return pair, nil
}

// check signs a message that can never be a checkpoint with both keys.
func (p *remotePair) check() error {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	payload := append([]byte("kuorun-kms-check/v1\n"+p.d.Stage+"\n"+p.d.Log+"\n"), nonce...)
	for _, key := range []remoteKey{p.ed, p.mldsa} {
		if _, err := key.Sign(nil, payload, nil); err != nil {
			return err
		}
	}
	return nil
}

// IdentityKMS returns the public side of a witness that signs with two pinned
// KMS keys. Both keys must answer first. The same pins always give the same
// identity, however their file is formatted.
func IdentityKMS(d config.Deployment, name, logKey string, pins []byte, api SignAPI) (installation.Identity, error) {
	if !validIdentity(d, name, logKey) {
		return installation.Identity{}, errors.New("invalid identity")
	}
	pair, err := newRemotePair(d, name, pins, api)
	if err != nil {
		return installation.Identity{}, err
	}
	if err := pair.check(); err != nil {
		return installation.Identity{}, err
	}
	return installation.Identity{LogKey: logKey, Public: pair.public, PublicMLDSA: pair.publicMLDSA, KMSPins: pair.pins}, nil
}

// CreateKMS prepares an installation that signs with two pinned KMS keys and
// returns both verifier keys as a JSON list.
func CreateKMS(d config.Deployment, root, name, logKey string, pins []byte, api SignAPI) (string, error) {
	id, err := IdentityKMS(d, name, logKey, pins, api)
	if err != nil {
		return "", err
	}
	if err := installation.Create(d, root, id, nil); err != nil {
		return "", err
	}
	return VerifierKeys(id)
}

// openKMS returns nil when the installation has no KMS pins.
func openKMS(d config.Deployment, root string, api SignAPI) (*remotePair, error) {
	pins, err := os.ReadFile(filepath.Join(root, installation.KMSPins))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := onlyExternal(root); err != nil {
		return nil, err
	}
	id, err := installation.ReadIdentity(d, root)
	if err != nil {
		return nil, err
	}
	v, err := note.NewVerifier(id.Public)
	if err != nil {
		return nil, err
	}
	pair, err := newRemotePair(d, v.Name(), pins, api)
	if err != nil {
		return nil, err
	}
	if id.Public != pair.public || id.PublicMLDSA != pair.publicMLDSA {
		return nil, ErrMismatch
	}
	return pair, nil
}

func onlyExternal(root string) error {
	for _, name := range []string{installation.Private, installation.PrivateMLDSA} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			return errors.New("mixed key custody")
		}
	}
	return nil
}

// logSigner signs the checkpoints of a log with a remote Ed25519 key.
type logSigner struct {
	note.Verifier
	key remoteKey
}

func (s logSigner) Sign(msg []byte) ([]byte, error) { return s.key.Sign(nil, msg, nil) }

// LogSigner returns the signer of a log whose Ed25519 key stays in AWS KMS.
// The public key is pinned, as for a witness. Nil selects AWS KMS.
func LogSigner(name, arn, public string, api SignAPI) (note.Signer, error) {
	home := keyARN.FindStringSubmatch(arn)
	raw, err := installation.DecodeKey(public, ed25519.PublicKeySize)
	if home == nil || err != nil {
		return nil, errors.New("the key of the log needs a complete ARN and its public key")
	}
	key, err := note.NewEd25519VerifierKey(name, raw)
	if err != nil {
		return nil, err
	}
	v, err := note.NewVerifier(key)
	if err != nil {
		return nil, err
	}
	if api == nil {
		if api, err = newKMS(home[1]); err != nil {
			return nil, err
		}
	}
	return logSigner{v, remoteKey{api, arn, types.SigningAlgorithmSpecEd25519Sha512, ed25519.PublicKey(raw)}}, nil
}
