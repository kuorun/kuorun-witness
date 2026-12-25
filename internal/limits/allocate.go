package limits

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/durable"
)

const (
	// limitsFile is written last. A directory without it is incomplete.
	limitsFile = "limits.json"
	// current is a link to the directory in force, among those that Sync makes.
	current = "current"
	// calibration is the token of the operator while there are no clients.
	calibration = "calibration"
)

// Reservations is the file that the console exports with the reservations a
// witness has accepted. It has no credentials.
type Reservations struct {
	Profile     string
	Node        string
	Policy      Policy
	Allocations []Allocation
}

// Allocation is the share of one client.
type Allocation struct {
	ID     string
	Client string // Name of the client, only shown to the operator.
	RPM    int
	Kept   bool `json:"-"` // The token comes from the previous directory.
}

// Allocate creates dir with one token for each reservation and the limits file
// that admits them. Tokens found in the previous directory are kept. The
// result only applies once the operator installs it.
func Allocate(d config.Deployment, export []byte, dir, previous string) (*Reservations, error) {
	var r Reservations
	if err := json.Unmarshal(export, &r); err != nil {
		return nil, errors.New("invalid reservations file")
	}
	if r.Profile != "kuorun-reservations-"+d.Stage+"-v2" {
		return nil, errors.New("reservations belong to another environment or version")
	}
	if previous != "" {
		// A wrong path would silently replace the token of every client.
		if _, err := os.Stat(filepath.Join(previous, limitsFile)); err != nil {
			return nil, err
		}
	}
	file := File{Stage: d.Stage, Node: r.Node, Policy: r.Policy}
	tokens := map[string]string{}
	sum := 0
	for i, a := range r.Allocations {
		// The identifier becomes a file name.
		if !identifier.MatchString(a.ID) || tokens[a.ID] != "" {
			return nil, errors.New("invalid or repeated reservation")
		}
		token, kept, err := token(previous, a.ID)
		if err != nil {
			return nil, err
		}
		r.Allocations[i].Kept = kept
		tokens[a.ID] = token
		file.Clients = append(file.Clients, Client{ID: a.ID, Hash: hashToken(token), RPM: a.RPM})
		sum += a.RPM
	}
	if sum > r.Policy.RPM {
		return nil, errors.New("reservations exceed the limit of the witness")
	}
	if len(tokens) == 0 {
		probe, _, err := token("", calibration)
		if err != nil {
			return nil, err
		}
		tokens[calibration] = probe
		file.Probe = hashToken(probe)
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, err
	}
	// The same rules that the witness applies when it loads the file.
	q := &Quota{cfg: config.Config{Deployment: d}, total: window{limit: maxRPM}}
	if _, err := q.apply(data); err != nil {
		return nil, err
	}

	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	for name, token := range tokens {
		if err := durable.Write(filepath.Join(dir, name), []byte(token)); err != nil {
			return nil, err
		}
	}
	return &r, durable.Write(filepath.Join(dir, limitsFile), data)
}

// token returns the token that a client already uses, or a new one.
func token(previous, name string) (value string, kept bool, err error) {
	if previous != "" {
		data, err := os.ReadFile(filepath.Join(previous, name))
		if err == nil {
			value = strings.TrimSpace(string(data))
			if !tokenHash.MatchString(value) {
				return "", false, fmt.Errorf("invalid previous token of %s", name)
			}
			return value, true, nil
		}
		if !os.IsNotExist(err) {
			return "", false, err
		}
	}
	random := make([]byte, 32)
	rand.Read(random)
	return hex.EncodeToString(random), false, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
