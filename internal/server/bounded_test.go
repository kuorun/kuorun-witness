package server

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"kuo.run/witness/internal/testkit"
)

func TestBoundedListener(t *testing.T) {
	inner := testkit.Must(net.Listen("tcp", "127.0.0.1:0"))
	l := &boundedListener{Listener: inner, places: make(chan struct{}, 1), closed: make(chan struct{})}
	type accepted struct {
		conn net.Conn
		err  error
	}
	results := make(chan accepted)
	go func() {
		for {
			conn, err := l.Accept()
			results <- accepted{conn, err}
			if err != nil {
				return
			}
		}
	}()
	for range 2 {
		conn := testkit.Must(net.Dial("tcp", inner.Addr().String()))
		defer conn.Close()
	}
	first := <-results
	select {
	case <-results:
		t.Fatal("more connections than places")
	case <-time.After(100 * time.Millisecond):
	}
	// Closing twice, as an HTTP server may do, frees a single place.
	first.conn.Close()
	first.conn.Close()
	if second := <-results; second.err != nil {
		t.Fatal(second.err)
	}
	if len(l.places) != 1 {
		t.Fatal("places in use", len(l.places))
	}
	// A listener without places still ends.
	l.Close()
	if last := <-results; !errors.Is(last.err, net.ErrClosed) {
		t.Fatal(last.err)
	}
}

func TestConnectionsOfOneAddress(t *testing.T) {
	inner := testkit.Must(net.Listen("tcp", "127.0.0.1:0"))
	l := &boundedListener{Listener: inner, places: make(chan struct{}, 8), closed: make(chan struct{}), each: 2}
	defer l.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	dial := func(from string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: time.Second}
		conn := testkit.Must(d.Dial("tcp", inner.Addr().String()))
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	dial("127.0.0.1")
	dial("127.0.0.1")
	first, second := <-accepted, <-accepted
	third := dial("127.0.0.1")
	third.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := third.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("one address over its limit", err)
	}
	dial("127.0.0.2")
	other := <-accepted
	// The listener holds one more place for the connection that it waits for.
	inUse := func(connections, addresses int) {
		t.Helper()
		testkit.Eventually(t, "the places", func() bool {
			l.mu.Lock()
			defer l.mu.Unlock()
			return len(l.places) == connections+1 && len(l.open) == addresses
		})
	}
	inUse(3, 2)
	first.Close()
	first.Close()
	dial("127.0.0.1")
	for _, conn := range []net.Conn{<-accepted, second, other} {
		conn.Close()
	}
	inUse(0, 0)
}

func TestSourceOfConnections(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.7:1234":              "192.0.2.7/32",
		"[::ffff:192.0.2.7]:1":        "192.0.2.7/32",
		"[2001:db8:1:2:3:4:5:6]:1":    "2001:db8:1:2::/64",
		"[fe80::1%eth0]:1":            "fe80::/64",
		"[2001:db8:1:2:ffff::9]:4000": "2001:db8:1:2::/64",
	} {
		if got := source(testkit.Must(net.ResolveTCPAddr("tcp", remote))).String(); got != want {
			t.Errorf("%s: %s", remote, got)
		}
	}
	for _, bad := range []string{"0", "-1", "a", "1000000"} {
		if _, err := perAddress(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if n, err := perAddress(""); n != 0 || err != nil {
		t.Fatal("limit that nobody asked for")
	}
}
