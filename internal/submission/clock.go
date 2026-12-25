package submission

import (
	"net/http/httptrace"
	"sync"
	"time"
)

// farthest is the longest round trip that is taken off. A witness could delay
// its connections to look faster.
const farthest = 400 * time.Millisecond

// clock measures one exchange. The parts of a connection report from several
// goroutines, some of them after the end.
type clock struct {
	mu             sync.Mutex
	dialled        map[string]time.Time
	trip           time.Duration
	sent, answered time.Time
}

func (c *clock) trace() *httptrace.ClientTrace {
	c.dialled = map[string]time.Time{}
	return &httptrace.ClientTrace{
		ConnectStart: func(_, address string) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.dialled[address] = time.Now()
		},
		ConnectDone: func(_, address string, err error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if err == nil {
				c.trip = time.Since(c.dialled[address])
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.sent = time.Now()
		},
		GotFirstResponseByte: func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.answered = time.Now()
		},
	}
}

// took is the time between the request and its answer without one round trip.
// It is 0 when the witness answered before it had the whole request.
func (c *clock) took() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return max(0, c.answered.Sub(c.sent)-min(c.trip, farthest))
}
