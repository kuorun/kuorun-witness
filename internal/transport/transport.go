// Package transport loads and renews the certificates of a listener. The link
// between a gateway and its witness uses mutual TLS, where each side trusts a
// dedicated authority for its peer. A public listener has a certificate only.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// Link holds the certificates of one side. They can be renewed while
// connections stay open.
type Link struct {
	dir            string
	public         bool
	client, server atomic.Pointer[tls.Config]
}

// Open reads cert.pem, key.pem and peer-ca.pem from dir.
func Open(dir string) (*Link, error) {
	l := &Link{dir: dir}
	return l, l.Reload()
}

// OpenPublic reads cert.pem and key.pem from dir, for a listener that anyone
// can reach. Load balancers and clients of the protocol may still use TLS 1.2.
func OpenPublic(dir string) (*Link, error) {
	l := &Link{dir: dir, public: true}
	return l, l.Reload()
}

// Check reads the certificates without applying them.
func (l *Link) Check() error {
	_, err := l.read()
	return err
}

// Reload applies the certificates to new connections.
func (l *Link) Reload() error {
	cfg, err := l.read()
	if err != nil {
		return err
	}
	server := cfg.Clone()
	if !l.public {
		server.ClientAuth = tls.RequireAndVerifyClientCert
	}
	l.client.Store(cfg)
	l.server.Store(server)
	return nil
}

func (l *Link) read() (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(l.dir, "cert.pem"), filepath.Join(l.dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	if l.public {
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
	}
	authority, err := os.ReadFile(filepath.Join(l.dir, "peer-ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(authority) {
		return nil, errors.New("invalid peer CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pool, ClientCAs: pool}, nil
}

// ServerConfig follows every renewal. On a private link it requires a client
// certificate signed by the peer authority.
func (l *Link) ServerConfig() *tls.Config {
	cfg := l.server.Load().Clone()
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return l.server.Load(), nil }
	return cfg
}

// RoundTripper connects to the peer. It ignores proxy variables and opens at
// most the given number of connections. Idle ones close before the 30 seconds
// of the server, so that a request never meets a connection being closed.
func (l *Link) RoundTripper(connections int) *http.Transport {
	return &http.Transport{
		DialTLSContext:      l.dial,
		DisableCompression:  true,
		MaxConnsPerHost:     connections,
		MaxIdleConnsPerHost: connections,
		IdleConnTimeout:     20 * time.Second,
	}
}

func (l *Link) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second}, Config: l.client.Load()}
	return d.DialContext(ctx, network, addr)
}

// Expiry returns the last valid moment of the own certificate, or the zero
// time when it cannot be read.
func (l *Link) Expiry() time.Time {
	leaf, err := x509.ParseCertificate(l.client.Load().Certificates[0].Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter
}
