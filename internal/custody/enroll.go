package custody

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"filippo.io/mldsa"
	cos "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
)

var challengeID = regexp.MustCompile("^[0-9a-f-]{36}/[0-9a-f-]{36}$")

// checkChallenge accepts the enrolment challenges of one stage. Their fixed
// prefix keeps them apart from checkpoints and from any other signed message.
func checkChallenge(d config.Deployment, challenge string) error {
	id, ok := strings.CutPrefix(challenge, "kuo.run/"+d.Stage+"/enroll/")
	if !ok || !challengeID.MatchString(id) {
		return errors.New("invalid challenge")
	}
	return nil
}

// Prove signs an enrolment challenge with the local Ed25519 key and returns
// the base64 signature. Only the local commands sign challenges. The HTTP
// service has no such operation.
func Prove(d config.Deployment, root, challenge string) (string, error) {
	if err := checkChallenge(d, challenge); err != nil {
		return "", err
	}
	id, err := installation.ReadIdentity(d, root)
	if err != nil {
		return "", err
	}
	if id.KMSPins != nil {
		return "", errors.New("use prove-hybrid with a KMS installation")
	}
	signer, err := localEd25519(root)
	if err != nil {
		return "", err
	}
	signature, err := signer.Sign([]byte(challenge))
	return base64.StdEncoding.EncodeToString(signature), err
}

// hybridProof is the answer to a challenge. Both signatures also cover both
// public keys, so that neither can be presented with another partner.
type hybridProof struct {
	Name    string `json:"name"` // Of the witness. It is part of its verifier keys.
	Ed25519 string `json:"ed25519"`
	EdProof string `json:"edProof"`
	MLDSA44 string `json:"mlDsa44"`
	PQProof string `json:"pqProof"`
}

// ProveHybrid signs an enrolment challenge with both keys and returns the
// proof as JSON. Nil selects AWS KMS for external keys.
func ProveHybrid(d config.Deployment, root, challenge string, api SignAPI) (string, error) {
	if err := checkChallenge(d, challenge); err != nil {
		return "", err
	}
	remote, err := openKMS(d, root, api)
	if err != nil {
		return "", err
	}
	if remote != nil {
		public := remote.mldsa.public.(*mldsa.PublicKey).Bytes()
		return answer(remote.mldsaSigner.Name(), challenge, remote.ed.public.(ed25519.PublicKey), public,
			func(msg []byte) ([]byte, error) { return remote.ed.Sign(nil, msg, nil) },
			func(msg []byte) ([]byte, error) { return remote.mldsa.Sign(nil, msg, nil) })
	}
	id, err := installation.ReadIdentity(d, root)
	if err != nil {
		return "", err
	}
	ed, err := localEd25519(root)
	if err != nil {
		return "", err
	}
	v, err := note.NewVerifier(id.Public)
	if err != nil || v.Name() != ed.Name() || v.KeyHash() != ed.KeyHash() {
		return "", errors.New("invalid Ed25519 verifier")
	}
	public, err := installation.KeyBytes(id.Public)
	if err != nil {
		return "", err
	}
	pq, err := localMLDSA(root)
	if err != nil {
		return "", err
	}
	return answer(ed.Name(), challenge, public, pq.PublicKey().Bytes(), ed.Sign,
		func(msg []byte) ([]byte, error) { return pq.Sign(nil, msg, nil) })
}

func answer(name, challenge string, ed, pq []byte, signEd, signPQ func([]byte) ([]byte, error)) (string, error) {
	encode := base64.StdEncoding.EncodeToString
	p := hybridProof{Name: name, Ed25519: encode(ed), MLDSA44: encode(pq)}
	msg := []byte(challenge + "/" + p.Ed25519 + "/" + p.MLDSA44)
	signature, err := signEd(msg)
	if err != nil {
		return "", err
	}
	p.EdProof = encode(signature)
	if signature, err = signPQ(msg); err != nil {
		return "", err
	}
	p.PQProof = encode(signature)
	out, err := json.Marshal(p)
	return string(out), err
}

func localEd25519(root string) (note.Signer, error) {
	private, err := os.ReadFile(filepath.Join(root, installation.Private))
	if err != nil {
		return nil, err
	}
	return note.NewSigner(string(private))
}

// localMLDSA imports the seed of a note key, once the reference implementation
// has validated its encoding.
func localMLDSA(root string) (*mldsa.PrivateKey, error) {
	private, err := os.ReadFile(filepath.Join(root, installation.PrivateMLDSA))
	if err != nil {
		return nil, err
	}
	if _, err := cos.NewMLDSASigner(string(private)); err != nil {
		return nil, err
	}
	// PRIVATE+KEY+name+hash+base64(type || seed)
	fields := strings.SplitN(string(private), "+", 5)
	raw, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
	if err != nil || len(raw) != 1+mldsa.PrivateKeySize {
		return nil, errors.New("invalid ML-DSA private key")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA44(), raw[1:])
}
