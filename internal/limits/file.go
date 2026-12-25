package limits

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"filippo.io/mldsa"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/installation"
)

// File is the second version of the limits file. It names the witness, its
// public keys and the allocation of each client. Tokens only appear as
// SHA-256 hashes.
type File struct {
	Stage, Node string
	Policy      Policy
	Clients     []Client
	// Probe is the hash of the operator's own token. It is only valid while
	// there are no clients, to measure the capacity of a new witness.
	Probe string
}

// Policy is what the operator offers with one witness.
type Policy struct {
	Revision, Origin, Ed, PQ, Checksum string
	Slots, RPM, PerClient              int
}

// Client is one reservation.
type Client struct {
	ID, Hash string
	RPM      int
}

var (
	identifier = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	tokenHash  = regexp.MustCompile("^[0-9a-f]{64}$") // A token has the same form.
	nodeName   = regexp.MustCompile("^[a-z0-9.-]{1,60}$")
)

// apply validates a limits file and returns the limit of each token hash.
func (q *Quota) apply(data []byte) (map[string]int, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&f) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid limits file")
	}
	p := f.Policy
	most := q.total.limit
	if q.cfg.RPM == "" {
		most = maxRPM // The operator only set the total of this file.
	}
	if f.Stage != q.cfg.Stage || p.Origin != q.cfg.Log || !validKeys(p.Ed, p.PQ) ||
		!identifier.MatchString(p.Revision) || !nodeName.MatchString(f.Node) ||
		p.Slots < 1 || p.Slots > maxClients || len(f.Clients) > p.Slots ||
		p.PerClient < 1 || p.PerClient > p.RPM || p.RPM > most {
		return nil, errors.New("invalid witness limits, origin or environment")
	}
	allocations := map[string]int{}
	seen := map[string]bool{}
	for _, c := range f.Clients {
		if !identifier.MatchString(c.ID) || seen[c.ID] || !tokenHash.MatchString(c.Hash) || allocations[c.Hash] != 0 || c.RPM < 1 || c.RPM > p.PerClient {
			return nil, errors.New("invalid client allocation")
		}
		seen[c.ID] = true
		allocations[c.Hash] = c.RPM
	}
	if len(allocations) == 0 {
		if !tokenHash.MatchString(f.Probe) {
			return nil, errors.New("initial calibration requires operator credential")
		}
		allocations[f.Probe] = 1
	} else if f.Probe != "" {
		return nil, errors.New("calibration is only available before first allocation")
	}
	if f.checksum() != p.Checksum {
		return nil, errors.New("configuration checksum mismatch")
	}
	q.total.limit = p.RPM
	q.file = &f
	if q.public != nil && q.cfg.PublicRPM == "" {
		q.public.limit(p.RPM)
	}
	return allocations, nil
}

func validKeys(ed, pq string) bool {
	if _, err := installation.DecodeKey(ed, ed25519.PublicKeySize); err != nil {
		return false
	}
	if pq == "" {
		return true
	}
	_, err := installation.DecodeKey(pq, mldsa.MLDSA44().PublicKeySize())
	return err == nil
}

// checksum covers the effective limits, never a token or its hash. It lets
// both ends compare what they apply. It is not remote attestation.
func (f *File) checksum() string {
	var allocations []string
	for _, c := range f.Clients {
		allocations = append(allocations, fmt.Sprintf("%s:%d", c.ID, c.RPM))
	}
	sort.Strings(allocations)
	p := f.Policy
	text := fmt.Sprintf("kuorun-limits-v2|%s|%s|%s|%s|%s|%s|%d|%d|%d|%s",
		f.Stage, p.Revision, f.Node, p.Origin, p.Ed, p.PQ, p.Slots, p.RPM, p.PerClient, strings.Join(allocations, ","))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
}

func (f *File) sameWitness(other *File) bool {
	a, b := f.Policy, other.Policy
	return f.Node == other.Node && a.Origin == b.Origin && a.Ed == b.Ed && a.PQ == b.PQ
}

// Hostname is the public name of a managed gateway for this witness. It does
// not reveal the operator or the log, and it does not change with the limits.
func (f *File) Hostname() string {
	zone := "witness.kuo.run"
	if f.Stage == config.Staging {
		zone = "staging." + zone
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{"kuorun-host-v1", f.Stage, f.Policy.Origin, f.Policy.Ed}, "\n")))
	return fmt.Sprintf("w-%x.%s", sum[:16], zone)
}

// MatchInstallation confirms that the limits name the keys below root. Limits
// without a file match any installation.
func (q *Quota) MatchInstallation(root string) error {
	f := q.File()
	if f == nil {
		return nil
	}
	for _, key := range []struct{ name, expected string }{
		{installation.Public, f.Policy.Ed},
		{installation.PublicMLDSA, f.Policy.PQ},
	} {
		raw, err := os.ReadFile(filepath.Join(root, key.name))
		if key.name == installation.PublicMLDSA && key.expected == "" && os.IsNotExist(err) {
			continue
		}
		if err != nil || !strings.HasPrefix(string(raw), f.Node+"+") {
			return errors.New("wrong witness identity or profile")
		}
		public, err := installation.KeyBytes(string(raw))
		if err != nil || base64.StdEncoding.EncodeToString(public) != key.expected {
			return errors.New("configuration does not match enrolled public key")
		}
	}
	return nil
}
