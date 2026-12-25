// Package counter keeps a number outside the host that shows whether the
// volumes of a witness are the last ones.
//
// The marker of a witness shows that its state was restored, but not that both
// volumes went back together while it was stopped. The guard therefore has a
// number that is also kept somewhere else, and both advance while the witness
// signs. Volumes from an earlier moment have a number that the other place left
// behind. A second copy of the volumes that is put into service moves the number
// too, and then the first one notices.
//
// Each number has a random part, so that two copies never choose the same one.
package counter

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"

	"kuo.run/witness/internal/durable"
)

var (
	// ErrBehind means that the place outside has a number that these volumes do
	// not know. They are not the last ones, or another copy of them is running.
	ErrBehind = errors.New("the outside counter does not belong to these volumes")
	// ErrLost means that the place outside lost the number, or is another place.
	ErrLost = errors.New("the outside counter is missing")
)

// Place is where the number is kept outside the host. Its version identifies
// one written value.
type Place interface {
	// Read returns an empty value when there is none.
	Read(ctx context.Context) (value, version string, err error)
	// Write replaces only the value with that version. An empty version means
	// that there must be none. After an error the value may have been written.
	Write(ctx context.Context, value, version string) (newVersion string, err error)
}

// number is a position of the counter. The zero one means none.
type number struct {
	n     uint64
	nonce string
}

var text = regexp.MustCompile(`^([1-9][0-9]{0,18}) ([0-9a-f]{32})$`)

func parse(s string) (number, error) {
	if s == "" {
		return number{}, nil
	}
	m := text.FindStringSubmatch(s)
	if m == nil {
		return number{}, errors.New("unreadable counter")
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	return number{n, m[2]}, err
}

func (n number) String() string {
	if n.n == 0 {
		return ""
	}
	return fmt.Sprintf("%d %s", n.n, n.nonce)
}

func (n number) next() number {
	var nonce [16]byte
	rand.Read(nonce[:])
	return number{n.n + 1, fmt.Sprintf("%x", nonce)}
}

// Counter is the number of one witness. Only the process that has the writer
// lock may use it, and one call at a time.
type Counter struct {
	place Place
	path  string // File in the guard.

	// accepted is known to be outside. proposed is written in the guard before
	// it goes out, and stays the same until it is known whether it arrived.
	accepted, proposed number
	version            string
}

// New prepares the counter kept in a file of the guard and in a place outside.
func New(place Place, path string) *Counter { return &Counter{place: place, path: path} }

// Used reports whether the guard has a counter.
func Used(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// load reads the two numbers of the guard.
func (c *Counter) load() error {
	raw, err := os.ReadFile(c.path)
	if errors.Is(err, fs.ErrNotExist) {
		c.accepted, c.proposed = number{}, number{}
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) != 3 || lines[1] == "" || lines[2] != "" {
		return errors.New("unreadable counter in the guard")
	}
	if c.accepted, err = parse(lines[0]); err == nil {
		c.proposed, err = parse(lines[1])
	}
	return err
}

func (c *Counter) store() error {
	return durable.Write(c.path, fmt.Appendf(nil, "%s\n%s\n", c.accepted, c.proposed))
}

// compare reads the place outside and settles which of the two numbers of the
// guard it has.
func (c *Counter) compare(ctx context.Context) error {
	value, version, err := c.place.Read(ctx)
	if err != nil {
		return fmt.Errorf("the outside counter cannot be read: %w", err)
	}
	outside, err := parse(value)
	if err != nil {
		return fmt.Errorf("outside: %w", err)
	}
	c.version = version
	switch {
	case outside == c.accepted:
		// Also a counter that nobody has created yet.
		return nil
	case outside.n == 0:
		return ErrLost
	case outside == c.proposed:
		c.accepted, c.proposed = c.proposed, number{}
		return nil
	case c.accepted.n == 0 && c.proposed.n == 0:
		return fmt.Errorf("%w: it is at %d and the guard has none", ErrBehind, outside.n)
	}
	return fmt.Errorf("%w: it is at %d and the guard at %d", ErrBehind, outside.n, max(c.accepted.n, c.proposed.n))
}

// Check compares both sides without changing them and returns the position.
func (c *Counter) Check(ctx context.Context) (uint64, error) {
	if err := c.load(); err != nil {
		return 0, err
	}
	err := c.compare(ctx)
	return c.accepted.n, err
}

// Start confirms that the volumes are the last ones and advances the number at
// once. Any copy of them made before this start is then an old one, and a place
// that cannot be written is discovered before the first signature.
func (c *Counter) Start(ctx context.Context) error {
	if err := c.load(); err != nil {
		return err
	}
	if err := c.compare(ctx); err != nil {
		return err
	}
	return c.Advance(ctx)
}

// Advance moves the number on both sides, so that every copy of the volumes made
// before the call is an old one. After an error that is not ErrBehind or ErrLost
// it can be called again.
func (c *Counter) Advance(ctx context.Context) error {
	// A number that an earlier call left halfway is also in the copies made since
	// then. It has to arrive, and only the next one leaves them behind.
	if c.proposed.n != 0 {
		if err := c.step(ctx); err != nil {
			return err
		}
	}
	return c.step(ctx)
}

// step sends the proposed number outside, or a new one when there is none.
func (c *Counter) step(ctx context.Context) error {
	if c.proposed.n == 0 {
		next := c.accepted.next()
		c.proposed = next
		if err := c.store(); err != nil {
			c.proposed = number{}
			return err
		}
	}
	version, writing := c.place.Write(ctx, c.proposed.String(), c.version)
	if writing == nil {
		c.accepted, c.proposed, c.version = c.proposed, number{}, version
		return nil
	}
	// It may have arrived although the answer did not, and a refusal means that
	// someone else moved it.
	if err := c.compare(ctx); err != nil {
		return err
	}
	if c.proposed.n == 0 {
		return nil
	}
	return fmt.Errorf("the outside counter cannot be written: %w", writing)
}

// Renew creates again a counter that was lost outside, or that went back there.
// It refuses when the place outside shows that the volumes are the old ones.
func (c *Counter) Renew(ctx context.Context) error {
	if err := c.load(); err != nil {
		return err
	}
	value, version, err := c.place.Read(ctx)
	if err != nil {
		return fmt.Errorf("the outside counter cannot be read: %w", err)
	}
	outside, err := parse(value)
	if err != nil {
		return fmt.Errorf("outside: %w", err)
	}
	if outside.n > 0 && outside.n >= c.accepted.n {
		if outside == c.accepted || outside == c.proposed {
			return errors.New("the outside counter belongs to these volumes, nothing to renew")
		}
		return fmt.Errorf("%w: it is at %d and the guard at %d", ErrBehind, outside.n, c.accepted.n)
	}
	c.version, c.proposed = version, number{}
	return c.Advance(ctx)
}
