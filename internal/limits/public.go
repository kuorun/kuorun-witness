package limits

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// Public bounds the submissions that carry no client token, which are those of
// the logs on a list and those of an open main log. They are counted once the
// submission has been verified and signed, also when its client leaves without
// the answer. Nobody else can then use up the allowance of a log with forged
// submissions, and no signature is free.
//
// Anyone can send the current checkpoint of a log again. Such a refresh is a
// valid submission, so refreshes have their own allowance and never take the
// place of new checkpoints.
//
// One log on a list can take a quarter of a minute at once, and all of them
// leave another quarter to an open main log.
type Public struct {
	mu        sync.Mutex
	total     window
	refreshes window
	listed    window
	reserved  bool // The main log is open and has its own part.
	refused   uint64
}

func newPublic(rpm string, reserved bool) (*Public, error) {
	limit := defaultRPM
	if rpm != "" {
		n, err := strconv.Atoi(rpm)
		if err != nil || n < 2 || n > maxRPM {
			return nil, errors.New("invalid KUO_PUBLIC_RPM")
		}
		limit = n
	}
	p := &Public{reserved: reserved}
	p.limit(limit)
	return p, nil
}

// limit changes the allowance and keeps the current minute.
func (p *Public) limit(rpm int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total.limit, p.refreshes.limit, p.listed.limit = rpm, max(1, rpm/2), rpm
	if p.reserved {
		p.listed.limit = rpm - rpm/4
	}
}

// burst is what one log on a list can submit at once.
func (p *Public) burst() float64 { return float64(max(firstSubmissions, p.total.limit/4)) }

// Admits reports whether there is room for one more update. A nil receiver has
// no limit.
func (p *Public) Admits(now time.Time, refresh bool, daily *Daily) bool {
	if p == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total.used(now) >= p.total.limit || refresh && p.refreshes.used(now) >= p.refreshes.limit ||
		daily != nil && p.listed.used(now) >= p.listed.limit || !daily.admits(now, refresh, p.burst()) {
		p.refused++
		return false
	}
	return true
}

// Count records a signed update.
func (p *Public) Count(now time.Time, refresh bool, daily *Daily) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total.accepted = append(p.total.accepted, now)
	if refresh {
		p.refreshes.accepted = append(p.refreshes.accepted, now)
	}
	if daily != nil {
		p.listed.accepted = append(p.listed.accepted, now)
	}
	daily.count(refresh)
}

func (p *Public) metrics(now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return fmt.Sprintf("kuorun_public_limit_rpm %d\nkuorun_public_used_rpm %d\nkuorun_public_limited_total %d\n",
		p.total.limit, p.total.used(now), p.refused)
}

// Resize applies a new allowance to a log without giving back what it used.
func (p *Public) Resize(daily *Daily, perDay int) {
	if p == nil || daily == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	daily.perDay = float64(perDay)
	daily.growth = min(daily.growth, daily.perDay)
	daily.refreshes = min(daily.refreshes, daily.perDay)
}

// Daily is what one log on a list may submit. It can save a whole day and
// recovers it evenly. A nil Daily has no limit.
type Daily struct {
	perDay            float64
	growth, refreshes float64 // What is left.
	spent             float64 // Of what it can submit at once.
	at                time.Time
}

// NewDaily returns the allowance of a log that has saved an hour. A whole day
// would let a client move its allowance from one log to the next.
func NewDaily(perDay int) *Daily {
	n := float64(perDay)
	saved := min(n, max(firstSubmissions, n/24))
	return &Daily{perDay: n, growth: saved, refreshes: saved}
}

func (d *Daily) admits(now time.Time, refresh bool, burst float64) bool {
	if d == nil {
		return true
	}
	if d.at.IsZero() {
		d.at = now
	}
	if elapsed := now.Sub(d.at); elapsed > 0 {
		earned := d.perDay * elapsed.Hours() / 24
		d.growth = min(d.perDay, d.growth+earned)
		d.refreshes = min(d.perDay, d.refreshes+earned)
		d.spent = max(0, d.spent-burst*elapsed.Minutes())
		d.at = now
	}
	if d.spent > burst-1 {
		return false
	}
	if refresh {
		return d.refreshes >= 1
	}
	return d.growth >= 1
}

func (d *Daily) count(refresh bool) {
	if d == nil {
		return
	}
	d.spent++
	if refresh {
		d.refreshes--
	} else {
		d.growth--
	}
}

// firstSubmissions is the least that a new log can send at once.
const firstSubmissions = 10

type withoutToken struct{}

// WithoutToken reports whether a submission arrived without a client token.
// It can only happen when the witness follows a list of logs or opens its main
// log.
func WithoutToken(ctx context.Context) bool { return ctx.Value(withoutToken{}) != nil }
