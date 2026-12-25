// Package policy decides whether a checkpoint carries the cosignatures that a
// client requires.
package policy

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"filippo.io/mldsa"
	"github.com/transparency-dev/formats/log"
	cos "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
)

const (
	maxNote       = 1 << 20
	maxKeys       = 32
	maxSignatures = 48

	// A cosignature counts for a day. Clocks may differ by five minutes.
	freshness = 24 * time.Hour
	clockSkew = 5 * time.Minute

	// The network operator runs shared infrastructure. Its keys may be pinned
	// to verify what it signs, but they never add an independent vote.
	networkOperator = "enigm"
)

// Policy is written by the client. Each organization has one vote, however
// many keys it holds. Field names and order are part of the identifier that
// observers store, so they cannot change.
type Policy struct {
	Stage             string
	Log               string // Verifier key of the log.
	Threshold         int    // Organizations required.
	QuorumPostQuantum int    // Of them, how many must sign with ML-DSA-44.
	QuorumBoth        int    // Of them, how many must sign with both types.
	Organizations     map[string][]string
}

var (
	errPolicy     = errors.New("invalid policy")
	errCheckpoint = errors.New("invalid checkpoint or signature")
	errQuorum     = errors.New("quorum failed")
)

// Parse reads a policy file. A misspelled field would weaken the policy without
// anyone noticing, so it is an error.
func Parse(raw []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", errPolicy, err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return Policy{}, fmt.Errorf("%w: unexpected data at the end", errPolicy)
	}
	return p, nil
}

// Verify checks a checkpoint against the policy at the current time.
func (p Policy) Verify(d config.Deployment, checkpoint []byte) error {
	return p.VerifyAt(d, checkpoint, time.Now())
}

// owner is the vote behind a pinned key.
type owner struct {
	organization string
	mldsa        bool
}

// VerifyAt checks a checkpoint against the policy as of a given moment.
func (p Policy) VerifyAt(d config.Deployment, checkpoint []byte, now time.Time) error {
	_, votes, err := p.votes(d, checkpoint)
	if err != nil {
		return err
	}
	first, last := now.Add(-freshness).Unix(), now.Add(clockSkew).Unix()
	if !p.enough(votes, func(v vote) bool { return v.at >= first && v.at <= last }) {
		return errQuorum
	}
	return nil
}

// Signed returns the tree of a checkpoint of any age, and the moment when it
// had the cosignatures that the policy requires. Everything in that tree
// existed by then.
func (p Policy) Signed(d config.Deployment, checkpoint []byte, now time.Time) (*log.Checkpoint, time.Time, error) {
	cp, votes, err := p.votes(d, checkpoint)
	if err != nil {
		return nil, time.Time{}, err
	}
	slices.SortFunc(votes, func(a, b vote) int { return cmp.Compare(a.at, b.at) })
	for _, last := range votes {
		if last.at > now.Add(clockSkew).Unix() {
			break
		}
		if p.enough(votes, func(v vote) bool { return v.at <= last.at }) {
			return cp, time.Unix(last.at, 0).UTC(), nil
		}
	}
	return nil, time.Time{}, errQuorum
}

// Pinned is the policy of whoever expects one witness to sign with all of its
// keys: one of any type, or one of each.
func Pinned(d config.Deployment, logKey string, keys []string) (Policy, error) {
	p := Policy{Stage: d.Stage, Log: logKey, Threshold: 1, Organizations: map[string][]string{"witness": keys}}
	for _, key := range keys {
		if _, postQuantum, err := witnessKey(key); err == nil && postQuantum {
			p.QuorumPostQuantum++
		}
	}
	switch {
	case len(keys) == 2 && p.QuorumPostQuantum == 1:
		p.QuorumBoth = 1
	case len(keys) != 1:
		return Policy{}, errPolicy
	}
	return p, p.Check(d)
}

// Check reports whether the policy is valid for a deployment.
func (p Policy) Check(d config.Deployment) error {
	_, _, err := p.keys(d)
	return err
}

// Cosignatures returns the lines of a reply that are valid for a checkpoint
// signed by the log and come from a key of the policy. A witness that answers
// with anything else then only loses its own vote.
func (p Policy) Cosignatures(d config.Deployment, checkpoint, reply string) string {
	verifiers, _, err := p.keys(d)
	if err != nil {
		return ""
	}
	known := note.VerifierList(verifiers...)
	var valid strings.Builder
	for line := range strings.Lines(reply) {
		if n, err := note.Open([]byte(checkpoint+line), known); err == nil && len(n.Sigs) == 2 && len(n.UnverifiedSigs) == 0 {
			valid.WriteString(line)
		}
	}
	return valid.String()
}

// vote is a valid cosignature of an organization of the policy.
type vote struct {
	owner
	at int64 // In seconds.
}

// votes verifies the signatures of a checkpoint and returns the cosignatures
// that can count.
func (p Policy) votes(d config.Deployment, checkpoint []byte) (*log.Checkpoint, []vote, error) {
	verifiers, owners, err := p.keys(d)
	if err != nil {
		return nil, nil, err
	}
	if len(checkpoint) > maxNote {
		return nil, nil, errCheckpoint
	}
	cp, _, _, err := log.ParseCheckpoint(checkpoint, d.Log, verifiers[0])
	if err != nil || len(cp.Hash) != sha256.Size {
		return nil, nil, errCheckpoint
	}
	// Verify all pinned keys together. A bad signature from a known key must
	// never pass as an absent vote, even when enough others voted.
	n, err := note.Open(checkpoint, note.VerifierList(verifiers...))
	if err != nil || !bytes.Equal([]byte(n.Text), cp.Marshal()) {
		return nil, nil, errCheckpoint
	}
	signatures := len(n.Sigs) + len(n.UnverifiedSigs)
	// note.Open drops repeated signatures. Counting lines finds them.
	if signatures > maxSignatures || bytes.Count(checkpoint, []byte("\n")) != 4+signatures {
		return nil, nil, errCheckpoint
	}
	var votes []vote
	for _, sig := range n.Sigs {
		if sig.Name == d.Log {
			continue
		}
		who, ok := owners[keyID(sig.Name, sig.Hash)]
		if !ok || who.organization == networkOperator {
			continue
		}
		at, err := cos.CosignatureTimestamp(sig)
		if err != nil {
			return nil, nil, errCheckpoint
		}
		votes = append(votes, vote{who, int64(at)})
	}
	return cp, votes, nil
}

// enough applies the thresholds to the votes that count.
func (p Policy) enough(votes []vote, counts func(vote) bool) bool {
	ed, mldsa := map[string]bool{}, map[string]bool{}
	for _, v := range votes {
		switch {
		case !counts(v):
		case v.mldsa:
			mldsa[v.organization] = true
		default:
			ed[v.organization] = true
		}
	}
	both := 0
	for organization := range mldsa {
		if ed[organization] {
			both++
		}
	}
	return len(ed)+len(mldsa)-both >= p.Threshold && len(mldsa) >= p.QuorumPostQuantum && both >= p.QuorumBoth
}

func keyID(name string, hash uint32) string { return fmt.Sprintf("%s+%08x", name, hash) }

// keys returns the verifiers of the policy, the log first, and the
// organization behind each witness key.
func (p Policy) keys(d config.Deployment) ([]note.Verifier, map[string]owner, error) {
	if p.Stage != d.Stage && !(p.Stage == "" && d.Stage == config.Staging) {
		return nil, nil, errPolicy
	}
	logKey, err := installation.LogVerifier(p.Log)
	if err != nil || logKey.Name() != d.Log || p.Threshold < 1 ||
		p.QuorumPostQuantum < 0 || p.QuorumPostQuantum > p.Threshold ||
		p.QuorumBoth < 0 || p.QuorumBoth > p.Threshold {
		return nil, nil, errPolicy
	}
	verifiers := []note.Verifier{logKey}
	owners := map[string]owner{}
	seen := map[string]bool{strings.SplitN(p.Log, "+", 3)[2]: true}
	for organization, keys := range p.Organizations {
		if organization == "" || strings.ToLower(strings.TrimSpace(organization)) != organization {
			return nil, nil, errPolicy
		}
		for _, key := range keys {
			if len(verifiers) > maxKeys {
				return nil, nil, errPolicy
			}
			v, mldsa, err := witnessKey(key)
			if err != nil || v.Name() == d.Log {
				return nil, nil, errPolicy
			}
			// The same key material can never vote twice under other names.
			material := strings.SplitN(key, "+", 3)[2]
			id := keyID(v.Name(), v.KeyHash())
			if _, ok := owners[id]; ok || seen[material] {
				return nil, nil, errPolicy
			}
			seen[material] = true
			owners[id] = owner{organization, mldsa}
			verifiers = append(verifiers, v)
		}
	}
	return verifiers, owners, nil
}

// witnessKey reads a cosignature key of either type in its canonical form.
func witnessKey(key string) (v note.Verifier, postQuantum bool, err error) {
	parts := strings.SplitN(key, "+", 3)
	if len(parts) != 3 {
		return nil, false, errPolicy
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || base64.StdEncoding.EncodeToString(raw) != parts[2] {
		return nil, false, errPolicy
	}
	switch len(raw) {
	case 1 + mldsa.MLDSA44().PublicKeySize():
		v, err := cos.NewMLDSAVerifier(key)
		if err != nil || fmt.Sprintf("%08x", v.KeyHash()) != parts[1] {
			return nil, false, errPolicy
		}
		return v, true, nil
	case 1 + ed25519.PublicKeySize:
		if _, err := note.NewVerifier(key); err != nil {
			return nil, false, err
		}
		v, err := cos.NewVerifierForCosignatureV1(key)
		return v, false, err
	}
	return nil, false, errPolicy
}
