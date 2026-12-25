// Package heartbeat runs a log that adds one entry a minute, and submits its
// checkpoint to a list of witnesses. A witness without other clients then still
// signs, and a missing signature shows a fault within minutes.
package heartbeat

import (
	"time"

	"github.com/transparency-dev/merkle/rfc6962"

	"kuo.run/witness/internal/tree"
)

// history is the content of the log. Entry n is the start of minute n in RFC
// 3339, so the whole log follows from its first minute. It needs no storage,
// and a restart or a second copy can never show another history.
type history struct {
	*tree.Tree
	start time.Time
}

func newHistory(start time.Time) history {
	h := history{start: start}
	h.Tree = tree.New(func(n uint64) ([]byte, error) { return rfc6962.DefaultHasher.HashLeaf(h.entry(n)), nil })
	return h
}

// size is the number of entries at a given time, or zero before the start.
func (h history) size(at time.Time) uint64 {
	if at.Before(h.start) {
		return 0
	}
	return uint64(at.Sub(h.start)/time.Minute) + 1
}

func (h history) entry(n uint64) []byte {
	return h.start.Add(time.Duration(n)*time.Minute).AppendFormat(nil, time.RFC3339)
}
