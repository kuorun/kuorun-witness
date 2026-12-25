package server

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

// boundedListener accepts a connection only when there is a place for it. With
// a limit for each address it also closes at once those that go over it.
type boundedListener struct {
	net.Listener
	places chan struct{}
	closed chan struct{}
	once   sync.Once

	each int // Connections of one address, or zero without a limit.
	mu   sync.Mutex
	open map[netip.Prefix]int
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		select {
		case l.places <- struct{}{}:
		case <-l.closed:
			return nil, net.ErrClosed
		}
		conn, err := l.Listener.Accept()
		if err != nil {
			<-l.places
			return nil, err
		}
		from := source(conn.RemoteAddr())
		if !l.enter(from) {
			conn.Close()
			<-l.places
			continue
		}
		return &boundedConn{Conn: conn, leave: sync.OnceFunc(func() { l.leave(from); <-l.places })}, nil
	}
}

func (l *boundedListener) enter(from netip.Prefix) bool {
	if l.each == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[from] >= l.each {
		return false
	}
	if l.open == nil {
		l.open = map[netip.Prefix]int{}
	}
	l.open[from]++
	return true
}

func (l *boundedListener) leave(from netip.Prefix) {
	if l.each == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[from]--; l.open[from] == 0 {
		delete(l.open, from)
	}
}

// source is who a connection comes from: one IPv4 address, or the network that
// an IPv6 host can choose its addresses from.
func source(remote net.Addr) netip.Prefix {
	addr, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return netip.Prefix{}
	}
	ip, bits := addr.Addr().Unmap().WithZone(""), 32
	if ip.Is6() {
		bits = 64
	}
	from, _ := ip.Prefix(bits)
	return from
}

// perAddress reads KUO_MAX_PER_ADDRESS. Empty means no limit.
func perAddress(text string) (int, error) {
	if text == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > maxConnections {
		return 0, errors.New("invalid KUO_MAX_PER_ADDRESS")
	}
	return n, nil
}

func (l *boundedListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type boundedConn struct {
	net.Conn
	leave func()
}

func (c *boundedConn) Close() error {
	defer c.leave()
	return c.Conn.Close()
}
