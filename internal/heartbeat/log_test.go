package heartbeat

import (
	"bytes"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"

	"kuo.run/witness/internal/testkit"
)

var start = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func TestSize(t *testing.T) {
	h := newHistory(start)
	for after, want := range map[time.Duration]uint64{
		-time.Nanosecond: 0, 0: 1, 59 * time.Second: 1, time.Minute: 2, 24*time.Hour - 1: 1440, 24 * time.Hour: 1441,
	} {
		if got := h.size(start.Add(after)); got != want {
			t.Errorf("%s after the start gave %d, want %d", after, got, want)
		}
	}
	// Clients can repeat the log from this text, so it never changes.
	if got := string(h.entry(1441)); got != "2027-01-02T00:01:00Z" {
		t.Fatal(got)
	}
	reference := testonly.New(rfc6962.DefaultHasher)
	for n := range uint64(1500) {
		reference.AppendData(h.entry(n))
	}
	if err := h.Grow(1500); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(testkit.Must(h.Root(1500)), reference.Hash()) {
		t.Fatal("the tree does not follow from its entries")
	}
}
