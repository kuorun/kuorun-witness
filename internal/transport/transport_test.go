package transport

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"kuo.run/witness/internal/testkit"
)

// serve answers every request that passes the handshake of a link.
func serve(t *testing.T, link *Link) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = link.ServerConfig()
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// dial returns the certificate that a server shows to a client without one.
func dial(addr string, version uint16) ([]byte, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{MinVersion: version, MaxVersion: version, InsecureSkipVerify: true})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n"); err != nil {
		return nil, err
	}
	// With TLS 1.3 the server refuses a client after its handshake.
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		return nil, err
	}
	return conn.ConnectionState().PeerCertificates[0].Raw, nil
}

func replace(t *testing.T, dir, from string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), testkit.Must(os.ReadFile(filepath.Join(from, name))), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPublicListener(t *testing.T) {
	dir := t.TempDir()
	testkit.Certificates(t, dir)
	own, other := filepath.Join(dir, "node"), filepath.Join(dir, "edge")
	if err := os.Remove(filepath.Join(own, "peer-ca.pem")); err != nil {
		t.Fatal(err)
	}
	link := testkit.Must(OpenPublic(own))
	addr := serve(t, link)
	first, err := dial(addr, tls.VersionTLS12)
	if err != nil {
		t.Fatal("TLS 1.2 without a client certificate", err)
	}
	if again, err := dial(addr, tls.VersionTLS13); err != nil || !bytes.Equal(first, again) {
		t.Fatal("TLS 1.3", err)
	}
	if _, err := dial(addr, tls.VersionTLS11); err == nil {
		t.Fatal("accepted TLS 1.1")
	}

	// A certificate without its key changes nothing, and a valid pair is used
	// by the next connection.
	expiry := link.Expiry()
	replace(t, own, other, "cert.pem")
	if link.Check() == nil || link.Reload() == nil {
		t.Fatal("accepted a certificate of another key")
	}
	if same, err := dial(addr, tls.VersionTLS12); err != nil || !bytes.Equal(first, same) || link.Expiry() != expiry || expiry.IsZero() {
		t.Fatal("lost the previous certificate", err)
	}
	replace(t, own, other, "key.pem")
	if err := link.Reload(); err != nil {
		t.Fatal(err)
	}
	if renewed, err := dial(addr, tls.VersionTLS12); err != nil || bytes.Equal(first, renewed) {
		t.Fatal("not renewed", err)
	}
}

func TestPrivateListener(t *testing.T) {
	dir := t.TempDir()
	testkit.Certificates(t, dir)
	node, edge := testkit.Must(Open(filepath.Join(dir, "node"))), testkit.Must(Open(filepath.Join(dir, "edge")))
	addr := serve(t, node)
	reply, err := (&http.Client{Transport: edge.RoundTripper(1)}).Get("https://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.TLS == nil || reply.TLS.Version != tls.VersionTLS13 {
		t.Fatal("mutual TLS needs version 1.3")
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		if _, err := dial(addr, version); err == nil {
			t.Fatal("client without a certificate")
		}
	}
	if err := os.Remove(filepath.Join(dir, "node", "peer-ca.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "node")); err == nil {
		t.Fatal("private listener without the authority of its peer")
	}
}
