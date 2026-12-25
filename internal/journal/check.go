package journal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/durable"
)

// Report is the result of reading a journal from the beginning.
type Report struct {
	Signed uint64 // Records in the last signed checkpoint.
	Intact uint64 // Of them, how many are here as they were signed.
	// Damaged has the places with a record that is not the signed one, or
	// without some that should be there. Days that were removed do not count.
	Damaged []string
}

// Check reads every record and compares it with the hashes, and the hashes with
// the last signed checkpoint. Anyone with the key of the log can write another
// journal that passes, so it also accepts a checkpoint that was kept elsewhere,
// such as the one that a witness publishes.
func Check(dir string, external []byte) (Report, error) {
	r, err := read(dir)
	if err != nil {
		return Report{}, err
	}
	defer r.close()
	signed, err := readSigned(dir, r.verifier)
	if err != nil {
		return Report{}, err
	}
	if err := matches(r.tree, signed); err != nil {
		return Report{}, err
	}
	if external != nil {
		if err := r.extends(external, signed.Size); err != nil {
			return Report{}, err
		}
	}
	report := Report{Signed: signed.Size}
	names, err := r.records.list()
	if err != nil {
		return Report{}, err
	}
	hash := leaves(r.hashes)
	next := uint64(0)
	for _, name := range names {
		place := func(format string, a ...any) {
			report.Damaged = append(report.Damaged, name+": "+fmt.Sprintf(format, a...))
		}
		number := 0
		err := eachLine(filepath.Join(r.records.dir, name), 0, func(line []byte) error {
			number++
			index, ok := indexOf(line)
			switch {
			case !ok || index < next:
				place("line %d is not a record", number)
				return nil
			case index >= signed.Size:
				return errStop
			case index > next && number > 1:
				place("%d records are missing before line %d", index-next, number)
			}
			next = index + 1
			want, err := hash(index)
			if err != nil {
				return err
			}
			if !bytes.Equal(rfc6962.DefaultHasher.HashLeaf(line), want) {
				place("record %d has changed", index)
				return nil
			}
			report.Intact++
			return nil
		})
		if err != nil {
			return Report{}, err
		}
		if info, err := os.Stat(filepath.Join(r.records.dir, name)); err == nil && name == signed.Records.Day && info.Size() < signed.Records.End {
			place("the last records are missing")
		}
	}
	return report, nil
}

// extends checks that the journal contains the tree of a checkpoint.
func (r *reader) extends(external []byte, size uint64) error {
	v, err := note.NewVerifier(r.verifier)
	if err != nil {
		return err
	}
	cp, _, _, err := log.ParseCheckpoint(external, r.Log, v)
	if err != nil {
		return errors.New("the checkpoint is not signed by this log")
	}
	if cp.Size > size {
		return fmt.Errorf("the checkpoint has %d records and this journal %d. It is an old copy, or somebody else signs with its key", cp.Size, size)
	}
	root, err := r.tree.Root(cp.Size)
	if err != nil {
		return err
	}
	if !bytes.Equal(root, cp.Hash) {
		return fmt.Errorf("this is not the journal that was signed with %d records. Its history was written again", cp.Size)
	}
	return nil
}

// Forget removes the content of the days before a date and returns how many.
// Their hashes stay, so the proofs of every other record remain valid, and so
// do the proofs that were already given.
func Forget(dir, before string) (int, error) {
	if _, err := time.Parse(dayLayout, before); err != nil {
		return 0, errors.New("expected a date such as 2027-01-31")
	}
	r, err := read(dir)
	if err != nil {
		return 0, err
	}
	defer r.close()
	signed, err := readSigned(dir, r.verifier)
	if err != nil {
		return 0, err
	}
	names, err := r.records.list()
	if err != nil {
		return 0, err
	}
	removed := 0
	for i, name := range names {
		// The last file is in use, and the content of a record is only removed
		// after its hash was signed.
		if name >= before || i == len(names)-1 || name >= signed.Records.Day {
			break
		}
		if err := os.Remove(filepath.Join(r.records.dir, name)); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, durable.SyncDir(r.records.dir)
}
