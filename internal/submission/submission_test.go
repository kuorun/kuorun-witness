package submission

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/testkit"
)

func proofOf(old uint64) ([][]byte, error) {
	if old == 0 {
		return nil, nil
	}
	return [][]byte{fmt.Appendf(nil, "%032d", old)}, nil
}

func TestSubmit(t *testing.T) {
	var bodies, tokens []string
	size := "3\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := string(testkit.Must(io.ReadAll(r.Body)))
		bodies, tokens = append(bodies, body), append(tokens, r.Header.Get("Authorization"))
		if !strings.HasPrefix(body, "old "+size) {
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, size)
			return
		}
		io.WriteString(w, "— atlas AAAA\n")
	}))
	defer server.Close()
	r := Request{URL: testkit.Must(Address(config.Staging, server.URL)), Token: "secret", Size: 9, Checkpoint: "text\n9\n", Proof: proofOf}
	reply, err := NewClient(time.Second).Submit(t.Context(), r)
	if err != nil || reply.Size != 9 || reply.Signatures != "— atlas AAAA\n" {
		t.Fatal(reply, err)
	}
	if len(bodies) != 2 || bodies[0] != "old 0\n\ntext\n9\n" || !strings.HasPrefix(bodies[1], "old 3\nMDAw") || tokens[0] != "Bearer secret" {
		t.Fatal(bodies, tokens)
	}
	// The caller learns that the witness is ahead.
	size = "12\n"
	if reply, err = NewClient(time.Second).Submit(t.Context(), r); err == nil || reply.Size != 12 {
		t.Fatal(reply, err)
	}
}

// The distance to the witness is not its fault, and time that it adds to the
// connection is not taken for distance without a limit.
func TestTook(t *testing.T) {
	const work = 150 * time.Millisecond
	listener := testkit.Must(net.Listen("tcp", "127.0.0.1:0"))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(work)
		io.WriteString(w, "— atlas AAAA\n")
	}))
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	c := NewClient(5 * time.Second)
	c.transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig
	r := Request{URL: server.URL + "/add-checkpoint", Size: 9, Checkpoint: "text\n9\n", Proof: proofOf}
	reply, err := c.Submit(t.Context(), r)
	if err != nil || reply.Took < work-time.Millisecond || reply.Took > work+100*time.Millisecond {
		t.Fatal(reply.Took, err)
	}
	start := time.Now()
	for trip, want := range map[time.Duration]time.Duration{
		0: 900 * time.Millisecond, 100 * time.Millisecond: 800 * time.Millisecond, 5 * time.Second: 500 * time.Millisecond,
	} {
		if got := (&clock{trip: trip, sent: start, answered: start.Add(900 * time.Millisecond)}).took(); got != want {
			t.Error(trip, got)
		}
	}
	if (&clock{sent: start, answered: start.Add(-time.Second)}).took() != 0 {
		t.Error("an early answer")
	}
}

func TestAddress(t *testing.T) {
	for prefix, want := range map[string]string{
		"https://example.org/witness/": "https://example.org/witness/add-checkpoint",
		"http://127.0.0.1:8080":        "http://127.0.0.1:8080/add-checkpoint",
		"http://localhost:1":           "", "http://example.org": "", "https://user@example.org": "", "https://example.org/?a=b": "",
		"https://example.org/#a": "", "ftp://example.org": "", "": "", "https://": "",
	} {
		if got, err := Address(config.Staging, prefix); got != want || (err == nil) != (want != "") {
			t.Error(prefix, got, err)
		}
	}
	if _, err := Address(config.Production, "http://127.0.0.1:8080"); err == nil {
		t.Error("plain HTTP in production")
	}
}

func TestOnlyPublic(t *testing.T) {
	visited := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { visited = true }))
	defer server.Close()
	c := NewClient(time.Second)
	c.OnlyPublic()
	for _, url := range []string{server.URL, strings.Replace(server.URL, "127.0.0.1", "localhost", 1)} {
		if _, err := c.Submit(context.Background(), Request{URL: url, Size: 1, Proof: proofOf}); err == nil || visited {
			t.Fatal("connected to a local address")
		}
	}
	for address, want := range map[string]bool{
		"192.0.2.10": true, "1.1.1.1": true, "2606:4700::1111": true,
		"10.0.0.1": false, "172.16.4.1": false, "192.168.1.20": false, "127.0.0.1": false, "169.254.169.254": false,
		"100.100.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false,
		"::1": false, "::": false, "fe80::1": false, "fd00:ec2::254": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
		"192.88.99.1": false, "::10.0.0.1": false, "100::1": false, "2001::1": false, "2001:20::1": false, "2002:a00:1::": false, "fec0::1": false,
	} {
		if public(netip.MustParseAddr(address)) != want {
			t.Error(address, want)
		}
	}
}
