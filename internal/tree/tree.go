// Package tree computes the roots and the proofs of an RFC 6962 tree whose
// leaves can be read again at any time. It only keeps the hashes of its large
// subtrees.
package tree

import (
	"errors"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// BlockLevel is the height of the smallest subtrees whose hash is kept. Below
// it the hashes are computed again, from at most 1,024 leaves for each node. A
// tree with a million leaves takes about 60 KiB.
const BlockLevel = 10

// Tree grows and never changes what it already has. Grow needs exclusive use.
// Everything else only reads.
type Tree struct {
	leaf   func(uint64) ([]byte, error)
	blocks [][][]byte // By height above BlockLevel, then by position.
}

// New returns an empty tree. The function gives the hash of a leaf, always the
// same one.
func New(leaf func(uint64) ([]byte, error)) *Tree {
	return &Tree{leaf: leaf, blocks: [][][]byte{nil}}
}

// Grow computes the hashes to keep for a size.
func (t *Tree) Grow(size uint64) error {
	for n := uint64(len(t.blocks[0])); n < size>>BlockLevel; n++ {
		hash, err := t.subtree(n<<BlockLevel, BlockLevel)
		if err != nil {
			return err
		}
		for height, index := 0, n; ; height, index = height+1, index>>1 {
			if height == len(t.blocks) {
				t.blocks = append(t.blocks, nil)
			}
			t.blocks[height] = append(t.blocks[height], hash)
			if index&1 == 0 {
				break
			}
			hash = rfc6962.DefaultHasher.HashChildren(t.blocks[height][index-1], hash)
		}
	}
	return nil
}

// subtree hashes the 2^level leaves that begin with first.
func (t *Tree) subtree(first uint64, level uint) ([]byte, error) {
	if level == 0 {
		return t.leaf(first)
	}
	level--
	left, err := t.subtree(first, level)
	if err != nil {
		return nil, err
	}
	right, err := t.subtree(first+1<<level, level)
	if err != nil {
		return nil, err
	}
	return rfc6962.DefaultHasher.HashChildren(left, right), nil
}

func (t *Tree) node(id compact.NodeID) ([]byte, error) {
	if id.Level < BlockLevel {
		return t.subtree(id.Index<<id.Level, id.Level)
	}
	height := id.Level - BlockLevel
	if height >= uint(len(t.blocks)) || id.Index >= uint64(len(t.blocks[height])) {
		return nil, errors.New("the tree has not grown to that size")
	}
	return t.blocks[height][id.Index], nil
}

// Root returns the root hash of a size that Grow has seen.
func (t *Tree) Root(size uint64) ([]byte, error) {
	if size == 0 {
		return rfc6962.DefaultHasher.EmptyRoot(), nil
	}
	nodes := compact.RangeNodes(0, size, nil)
	var hash []byte
	for i := len(nodes) - 1; i >= 0; i-- {
		left, err := t.node(nodes[i])
		if err != nil {
			return nil, err
		}
		if hash == nil {
			hash = left
		} else {
			hash = rfc6962.DefaultHasher.HashChildren(left, hash)
		}
	}
	return hash, nil
}

// Consistency proves that a size extends an earlier one. It is empty when they
// are equal or the earlier one is zero.
func (t *Tree) Consistency(from, to uint64) ([][]byte, error) {
	if from == 0 {
		return nil, nil
	}
	nodes, err := proof.Consistency(from, to)
	if err != nil {
		return nil, err
	}
	return t.prove(nodes)
}

// Inclusion proves that a leaf is in the tree of a size.
func (t *Tree) Inclusion(index, size uint64) ([][]byte, error) {
	nodes, err := proof.Inclusion(index, size)
	if err != nil {
		return nil, err
	}
	return t.prove(nodes)
}

func (t *Tree) prove(nodes proof.Nodes) ([][]byte, error) {
	hashes := make([][]byte, len(nodes.IDs))
	for i, id := range nodes.IDs {
		var err error
		if hashes[i], err = t.node(id); err != nil {
			return nil, err
		}
	}
	return nodes.Rehash(hashes, rfc6962.DefaultHasher.HashChildren)
}
