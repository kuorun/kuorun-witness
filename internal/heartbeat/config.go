package heartbeat

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/submission"
)

const (
	maxFile    = 64 << 20
	maxTargets = 10000
)

// settings is the description of the log. Its first minute and its key belong
// together: the same key with another start is a log with two histories.
type settings struct {
	Stage, Log, Start string

	KeyARN, Public string // Ed25519 key in AWS KMS and its raw public key.
	KeyFile        string // Note private key, only in staging.
}

// identity is what a valid description says.
type identity struct {
	start    time.Time
	signer   note.Signer
	verifier string // Verifier key.
}

// read validates a description against the deployment. It does not contact the
// key service.
func read(d config.Deployment, path string, api custody.SignAPI) (identity, error) {
	var s settings
	if err := decode(path, &s); err != nil {
		return identity{}, err
	}
	if s.Stage != d.Stage || s.Log != d.Log {
		return identity{}, errors.New("the log belongs to another KUO_STAGE or KUO_LOG_ORIGIN")
	}
	start, err := time.Parse(time.RFC3339, s.Start)
	if err != nil || !start.Truncate(time.Minute).Equal(start) {
		return identity{}, errors.New("Start must be a whole minute in RFC 3339")
	}
	id := identity{start: start.UTC()}
	switch {
	case s.KeyARN != "" && s.KeyFile == "":
		if id.signer, err = custody.LogSigner(s.Log, s.KeyARN, s.Public, api); err != nil {
			return identity{}, err
		}
		raw, err := base64.StdEncoding.DecodeString(s.Public)
		if err != nil {
			return identity{}, err
		}
		id.verifier, err = note.NewEd25519VerifierKey(s.Log, raw)
		return id, err
	case s.KeyFile != "" && s.KeyARN == "" && s.Public == "":
		if d.Stage != config.Staging {
			return identity{}, errors.New("a log with a local key is staging only")
		}
		id.signer, id.verifier, err = localKey(s.Log, s.KeyFile)
		return id, err
	}
	return identity{}, errors.New("set KeyARN and Public, or KeyFile")
}

// localKey reads a note private key and derives its verifier key.
func localKey(name, path string) (note.Signer, string, error) {
	private, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	text := strings.TrimSpace(string(private))
	signer, err := note.NewSigner(text)
	if err != nil || signer.Name() != name {
		return nil, "", errors.New("the key belongs to another log or cannot be read")
	}
	// PRIVATE+KEY+name+hash+base64(type || seed), already validated.
	fields := strings.SplitN(text, "+", 5)
	raw, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
	if err != nil || len(raw) != 1+ed25519.SeedSize {
		return nil, "", errors.New("the log needs an Ed25519 key")
	}
	public := ed25519.NewKeyFromSeed(raw[1:]).Public().(ed25519.PublicKey)
	verifier, err := note.NewEd25519VerifierKey(name, public)
	return signer, verifier, err
}

// offline stands for the key service where only the public key matters.
type offline struct{ custody.SignAPI }

// VerifierKey returns the key with which witnesses and clients verify the log.
func VerifierKey(d config.Deployment, path string) (string, error) {
	id, err := read(d, path, offline{})
	return id.verifier, err
}

type target struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Keys are its verifier keys. With them a reply only counts when all of
	// them signed the checkpoint.
	Keys []string `json:"keys,omitempty"`

	trust policy.Policy
}

var targetName = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,59}$")

// readTargets accepts a complete list or none of it.
func readTargets(d config.Deployment, verifier, path string) ([]target, error) {
	var targets []target
	if err := decode(path, &targets); err != nil {
		return nil, err
	}
	if targets == nil || len(targets) > maxTargets {
		return nil, fmt.Errorf("expected a list of up to %d witnesses", maxTargets)
	}
	seen := map[string]bool{}
	for i, t := range targets {
		if !targetName.MatchString(t.Name) || seen[t.Name] {
			return nil, fmt.Errorf("invalid or repeated name %q", t.Name)
		}
		seen[t.Name] = true
		address, err := submission.Address(d.Stage, t.URL)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.Name, err)
		}
		targets[i].URL = address
		if len(t.Keys) > 0 {
			if targets[i].trust, err = policy.Pinned(d, verifier, t.Keys); err != nil {
				return nil, fmt.Errorf("%s: invalid keys", t.Name)
			}
		}
	}
	return targets, nil
}

func decode(path string, into any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if len(data) > maxFile || dec.Decode(into) != nil || dec.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid file %s", path)
	}
	return nil
}
