package witness

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
)

// cosigned is a checkpoint with the signature of the log and every
// cosignature of this witness.
type cosigned struct {
	raw         []byte
	size        uint64
	first, last int64 // Earliest and latest cosignature time.
}

// verify checks the pinned log and every local cosigner, including on a cold
// start. A quiet log may have an old checkpoint. Freshness is up to clients.
func (s *store) verify(raw []byte) (cosigned, error) {
	var c cosigned
	invalid := fmt.Errorf("%w: invalid stored checkpoint", errIntegrity)
	if len(s.verifiers) < 2 {
		return c, invalid
	}
	n, err := note.Open(raw, note.VerifierList(s.verifiers...))
	if err != nil || len(n.Sigs) != len(s.verifiers) {
		return c, invalid
	}
	var cp log.Checkpoint
	if _, err := cp.Unmarshal([]byte(n.Text)); err != nil || cp.Origin != s.log ||
		len(cp.Hash) != sha256.Size || !bytes.Equal(cp.Marshal(), []byte(n.Text)) {
		return c, invalid
	}
	c.size = cp.Size
	for _, sig := range n.Sigs {
		if sig.Name == s.verifiers[0].Name() {
			continue
		}
		// Key ID, POSIX seconds and signature, for both cosignature types.
		b, err := base64.StdEncoding.DecodeString(sig.Base64)
		if err != nil || len(b) < 12 {
			return c, invalid
		}
		at := int64(binary.BigEndian.Uint64(b[4:12]))
		if at <= 0 {
			return c, invalid
		}
		if c.first == 0 || at < c.first {
			c.first = at
		}
		c.last = max(c.last, at)
	}
	// Strip unrelated signatures. Without signers note.Sign only serializes.
	n.UnverifiedSigs = nil
	c.raw, err = note.Sign(n)
	return c, err
}

// checkRecovery compares a restored state with a cosigned checkpoint kept
// elsewhere. It compares the text, because a resubmission of the same
// checkpoint has other cosignature times.
func (s *store) checkRecovery(local []byte) error {
	if len(local) == 0 {
		return errors.New("recovery requires a non-empty local checkpoint")
	}
	raw, err := os.ReadFile(s.recovery)
	if err != nil {
		return errors.New("recovery checkpoint unavailable")
	}
	expected, err := s.verify(raw)
	if err != nil {
		return errors.New("invalid recovery checkpoint")
	}
	if !sameTree(expected.raw, local) {
		return errors.New("recovery checkpoint differs from local head")
	}
	return nil
}

// sameTree compares the signed text of two checkpoints.
func sameTree(a, b []byte) bool {
	first, _, _ := bytes.Cut(a, []byte("\n\n"))
	second, _, _ := bytes.Cut(b, []byte("\n\n"))
	return bytes.Equal(first, second)
}
