package journal

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/tree"
)

const (
	proofHeader = "c2sp.org/tlog-proof@v1"
	maxHashes   = 63
	maxProof    = 2 << 20
)

// Proof shows that one record is in a tree with cosignatures. Its text is a
// C2SP tlog-proof whose extra data is the record itself, so a single file is
// enough. The extra data needs no trust, because the hashes start from it.
type Proof struct {
	Record     []byte
	Index      uint64
	Hashes     [][]byte
	Checkpoint []byte
}

func (p Proof) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nextra %s\nindex %d\n", proofHeader, base64.StdEncoding.EncodeToString(p.Record), p.Index)
	for _, hash := range p.Hashes {
		fmt.Fprintln(&b, base64.StdEncoding.EncodeToString(hash))
	}
	fmt.Fprintf(&b, "\n%s", p.Checkpoint)
	return b.String()
}

var errProof = errors.New("invalid proof")

// ParseProof reads the text of a proof.
func ParseProof(text []byte) (Proof, error) {
	var p Proof
	head, checkpoint, found := bytes.Cut(text, []byte("\n\n"))
	lines := strings.Split(string(head), "\n")
	if !found || len(text) > maxProof || len(lines) < 3 || len(lines) > 3+maxHashes || lines[0] != proofHeader {
		return p, errProof
	}
	extra, ok := strings.CutPrefix(lines[1], "extra ")
	if !ok {
		return p, fmt.Errorf("%w: it does not have the record", errProof)
	}
	var err error
	if p.Record, err = canonical(extra); err != nil {
		return p, err
	}
	index, ok := strings.CutPrefix(lines[2], "index ")
	if p.Index, err = strconv.ParseUint(index, 10, 63); !ok || err != nil || strconv.FormatUint(p.Index, 10) != index {
		return p, errProof
	}
	for _, line := range lines[3:] {
		hash, err := canonical(line)
		if err != nil || len(hash) != rfc6962.DefaultHasher.Size() {
			return p, errProof
		}
		p.Hashes = append(p.Hashes, hash)
	}
	// Copying a text often loses its last line end.
	p.Checkpoint = append(bytes.TrimSuffix(checkpoint, []byte("\n")), '\n')
	return p, nil
}

func canonical(text string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, errProof
	}
	return raw, nil
}

// Verified is what a valid proof says.
type Verified struct {
	Log   string
	Index uint64
	// Written is the time that the journal gave to the record. Only the journal
	// answers for it.
	Written string
	// Witnessed is the time by which the required witnesses had signed a tree
	// with the record.
	Witnessed time.Time
	Event     json.RawMessage
}

// Verify checks a proof with the policy of whoever receives it. It needs
// neither the journal nor the network.
func (p Proof) Verify(trust policy.Policy, now time.Time) (Verified, error) {
	name, _, _ := strings.Cut(trust.Log, "+")
	d, err := config.NewDeployment(trust.Stage, name)
	if err != nil {
		return Verified{}, err
	}
	cp, at, err := trust.Signed(d, p.Checkpoint, now)
	if err != nil {
		return Verified{}, err
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, p.Index, cp.Size, rfc6962.DefaultHasher.HashLeaf(p.Record), p.Hashes, cp.Hash); err != nil {
		return Verified{}, errors.New("the record is not in the signed tree")
	}
	r, err := parseRecord(p.Record)
	if err != nil || r.Index != p.Index {
		return Verified{}, errors.New("the content is not a record of a journal")
	}
	return Verified{Log: d.Log, Index: p.Index, Written: r.Time, Witnessed: at, Event: r.Event}, nil
}

// parseRecord accepts a record only as a journal writes it. Whoever has the
// key of a log can sign any text, and one with two readings would show
// different actions to different people.
func parseRecord(line []byte) (record, error) {
	var r record
	if err := Strict(line); err != nil {
		return r, err
	}
	if err := decode(line, &r); err != nil {
		return r, err
	}
	at, err := time.Parse(recordTime, r.Time)
	if err != nil {
		return r, err
	}
	salt, err := base64.RawURLEncoding.DecodeString(r.Salt)
	if err != nil {
		return r, err
	}
	var event bytes.Buffer
	if err := json.Compact(&event, r.Event); err != nil {
		return r, err
	}
	same := record{r.Index, at.Format(recordTime), base64.RawURLEncoding.EncodeToString(salt), event.Bytes()}.line()
	if len(salt) != saltSize || !bytes.HasPrefix(event.Bytes(), []byte("{")) || !bytes.Equal(same, line) {
		return r, errProof
	}
	return r, nil
}

// Visible is an event in which the characters that a terminal obeys, or does
// not show, are JSON escapes. Its value is the same.
func Visible(event []byte) string {
	var out strings.Builder
	for _, c := range string(event) {
		if unicode.IsGraphic(c) {
			out.WriteRune(c)
			continue
		}
		for _, unit := range utf16.Encode([]rune{c}) {
			fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return out.String()
}

// ParsePolicy reads a policy, or the network file that contains it.
func ParsePolicy(raw []byte) (policy.Policy, error) {
	var n network
	if decode(raw, &n) == nil && n.Policy.Log != "" {
		return n.Policy, nil
	}
	return policy.Parse(raw)
}

// reader reads the files of a journal that may be open in another process.
type reader struct {
	settings
	records, witnessed days
	verifier           string
	hashes             *os.File
	tree               *tree.Tree
}

func read(dir string) (*reader, error) {
	s, err := readSettings(dir)
	if err != nil {
		return nil, err
	}
	r := &reader{settings: s, records: days{dir: filepath.Join(dir, recordsDir)}, witnessed: days{dir: filepath.Join(dir, witnessedDir)}}
	if r.verifier, err = VerifierKey(dir); err != nil {
		return nil, err
	}
	if r.hashes, err = os.Open(filepath.Join(dir, hashesFile)); err != nil {
		return nil, err
	}
	r.tree = tree.New(leaves(r.hashes))
	return r, nil
}

func (r *reader) close() { r.hashes.Close() }

// Prove builds the proof of a record with the first checkpoint that has it, so
// it gives the earliest time that can be proved.
func Prove(dir string, index uint64) (Proof, error) {
	r, err := read(dir)
	if err != nil {
		return Proof{}, err
	}
	defer r.close()
	p := Proof{Index: index}
	if err := r.records.each(index, indexOf, func(line []byte) error {
		if n, ok := indexOf(line); ok && n == index {
			p.Record = line
			return errStop
		}
		return nil
	}); err != nil {
		return Proof{}, err
	}
	if p.Record == nil {
		return Proof{}, fmt.Errorf("there is no record %d, or its day was removed", index)
	}
	size := uint64(0)
	if err := r.witnessed.each(index, sizeOf, func(line []byte) error {
		var w witnessedLine
		if json.Unmarshal(line, &w) != nil || w.Size <= index {
			return nil
		}
		size, p.Checkpoint = w.Size, []byte(w.Note)
		return errStop
	}); err != nil {
		return Proof{}, err
	}
	if size == 0 {
		return Proof{}, fmt.Errorf("record %d waits for the cosignatures of the witnesses", index)
	}
	if err := r.tree.Grow(size); err != nil {
		return Proof{}, err
	}
	if p.Hashes, err = r.tree.Inclusion(index, size); err != nil {
		return Proof{}, err
	}
	root, err := r.tree.Root(size)
	if err != nil {
		return Proof{}, err
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, index, size, rfc6962.DefaultHasher.HashLeaf(p.Record), p.Hashes, root); err != nil {
		return Proof{}, fmt.Errorf("record %d has changed since it was signed", index)
	}
	return p, nil
}
