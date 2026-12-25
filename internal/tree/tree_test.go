package tree

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/testkit"
)

func leaf(n uint64) ([]byte, error) {
	return rfc6962.DefaultHasher.HashLeaf(fmt.Appendf(nil, "leaf %d", n)), nil
}

func grown(t *testing.T, size uint64) *Tree {
	t.Helper()
	tree := New(leaf)
	if err := tree.Grow(size); err != nil {
		t.Fatal(err)
	}
	return tree
}

func same(t *testing.T, what string, got, want [][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s has %d hashes, want %d", what, len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatal(what, "differs in", i)
		}
	}
}

// The reference implementation keeps every hash of the tree.
func TestMatchesReference(t *testing.T) {
	const last = 3<<BlockLevel + 77
	reference := testonly.New(rfc6962.DefaultHasher)
	for n := range uint64(last) {
		reference.AppendData(fmt.Appendf(nil, "leaf %d", n))
	}
	sizes := []uint64{1, 2, 3, 7, 8, 1023, 1024, 1025, 1536, 2047, 2048, 2049, 3071, 3072, 3073, last - 1, last}
	for _, to := range sizes {
		tree := grown(t, to)
		if !bytes.Equal(testkit.Must(tree.Root(to)), reference.HashAt(to)) {
			t.Fatal("root of", to)
		}
		for _, from := range sizes {
			if from > to {
				break
			}
			same(t, fmt.Sprintf("proof from %d to %d", from, to), testkit.Must(tree.Consistency(from, to)), testkit.Must(reference.ConsistencyProof(from, to)))
			same(t, fmt.Sprintf("proof of %d in %d", from-1, to), testkit.Must(tree.Inclusion(from-1, to)), testkit.Must(reference.InclusionProof(from-1, to)))
		}
	}
	if !bytes.Equal(testkit.Must(New(leaf).Root(0)), rfc6962.DefaultHasher.EmptyRoot()) {
		t.Fatal("root of an empty tree")
	}
}

// A large tree keeps few hashes, whether it grows or starts again.
func TestLargeTree(t *testing.T) {
	const size = 200_003
	hasher := rfc6962.DefaultHasher
	slow, again := New(leaf), grown(t, size)
	reference := (&compact.RangeFactory{Hash: hasher.HashChildren}).NewEmptyRange(0)
	for n := range uint64(size) {
		if err := reference.Append(testkit.Must(leaf(n)), nil); err != nil {
			t.Fatal(err)
		}
		if n%997 == 0 {
			if err := slow.Grow(n + 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := slow.Grow(size); err != nil {
		t.Fatal(err)
	}
	root := testkit.Must(reference.GetRootHash(nil))
	kept := 0
	for _, hashes := range again.blocks {
		kept += len(hashes)
	}
	if !bytes.Equal(testkit.Must(slow.Root(size)), root) || !bytes.Equal(testkit.Must(again.Root(size)), root) || kept > 2*size>>BlockLevel {
		t.Fatal("another tree, or too many hashes", kept)
	}
	for _, from := range []uint64{1, 5000, 131072, size - 1, size} {
		if err := proof.VerifyConsistency(hasher, from, size, testkit.Must(again.Consistency(from, size)), testkit.Must(again.Root(from)), root); err != nil {
			t.Fatal(from, err)
		}
	}
}

func TestErrorsAreReported(t *testing.T) {
	broken := errors.New("unreadable")
	tree := New(func(n uint64) ([]byte, error) {
		if n == 700 {
			return nil, broken
		}
		return leaf(n)
	})
	if err := tree.Grow(1024); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if _, err := tree.Root(701); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if _, err := tree.Inclusion(1, 1000); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if _, err := New(leaf).Root(5000); err == nil {
		t.Fatal("root of a size that has not grown")
	}
	if _, err := New(leaf).Inclusion(5, 5); err == nil {
		t.Fatal("proof of a leaf outside the tree")
	}
}
