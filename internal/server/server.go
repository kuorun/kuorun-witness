// Package server runs a witness or a gateway as a system service: listeners,
// signals, supervision and an orderly end.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/klog/v2"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/version"
)

// shutdownTimeout is what active requests have to finish. Supervisors should
// wait longer before they kill the process.
const shutdownTimeout = 15 * time.Second

// checkInterval is how often the process looks for a new limits file.
var checkInterval = 10 * time.Second

// maxConnections leaves file descriptors for the state when clients open more
// connections than they use. The rest wait in the queue of the system.
const maxConnections = 2048

// Service is a handler whose limits and certificates can be renewed without
// losing the current minute or the open connections.
type Service interface {
	http.Handler
	Reload() error
}

// Options describe how to serve.
type Options struct {
	Config config.Config
	Mode   string // Name of the command, for the first log line.
	// TLS is set when the main listener has a certificate.
	TLS *tls.Config
	// Public serves the main listener instead of the service, when anyone can
	// reach it. It is optional.
	Public http.Handler
	// Monitor is served on the loopback monitor address when it is not nil.
	Monitor http.Handler
	// Changed says that the files of the limits have new contents. It is
	// optional.
	Changed func() bool
	// Stalled holds back the supervisor signal of a process that no longer
	// advances. It is optional.
	Stalled func() bool
	// Background runs next to the listeners and ends with its context. It is
	// optional.
	Background func(context.Context)
}

// StructuredLogs writes one JSON object per line on standard error, including
// what the libraries log.
func StructuredLogs() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetLogLoggerLevel(slog.LevelError)
	slog.SetDefault(logger)
	klog.SetSlogLogger(logger)
}

// Run serves until the process receives SIGINT or SIGTERM. SIGHUP renews
// limits and certificates, and so does a new limits file by itself.
func Run(service Service, o Options) error {
	each, err := perAddress(o.Config.PerAddress)
	if err != nil {
		return err
	}
	srv := newServer(o.Config.Listen, service)
	srv.TLSConfig = o.TLS
	if o.Public != nil {
		srv.Handler = o.Public
		srv.ErrorLog = log.New(withoutHandshakes{}, "", 0)
	}
	if o.Monitor != nil {
		stop, err := serveMonitor(o.Config.MonitorAddress(), o.Monitor)
		if err != nil {
			return err
		}
		defer stop()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go renew(ctx, service, o.Changed)
	go watchdog(ctx, o.Stalled)
	if o.Background != nil {
		done := make(chan struct{})
		go func() { defer close(done); o.Background(ctx) }()
		defer func() { cancel(); <-done }()
	}
	slog.Info("starting", "version", version.String(), "stage", o.Config.Stage, "origin", o.Config.Log, "mode", o.Mode, "listen", o.Config.Listen)
	return serve(ctx, srv, each)
}

// withoutHandshakes logs what a server reports, except the connections that
// never became a request. Anyone can open them, and they name the address of
// whoever did.
type withoutHandshakes struct{}

func (withoutHandshakes) Write(line []byte) (int, error) {
	if !bytes.HasPrefix(line, []byte("http: TLS handshake error")) {
		slog.Error(string(bytes.TrimSpace(line)))
	}
	return len(line), nil
}

func newServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      12 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func serveMonitor(addr string, handler http.Handler) (stop func() error, err error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 15 * time.Second}
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("local monitor stopped", "error", err)
		}
	}()
	return srv.Close, nil
}

// serve waits for active handlers before it returns, so that the caller can
// then release the writer lock.
func serve(ctx context.Context, srv *http.Server, each int) error {
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	listener = &boundedListener{Listener: listener, places: make(chan struct{}, maxConnections), closed: make(chan struct{}), each: each}
	done := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			done <- srv.ServeTLS(listener, "", "")
		} else {
			done <- srv.Serve(listener)
		}
	}()
	notify("READY=1")
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	notify("STOPPING=1")
	timeout, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(timeout); err != nil {
		return err
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func renew(ctx context.Context, service Service, changed func() bool) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)
	look := time.NewTicker(checkInterval)
	defer look.Stop()
	refused := "" // A file that is not valid is tried again, and logged once.
	for {
		select {
		case <-ctx.Done():
			return
		case <-look.C:
			if changed == nil || !changed() {
				continue
			}
		case <-signals:
			refused = ""
		}
		if err := service.Reload(); err != nil {
			if err.Error() != refused {
				slog.Error("configuration unchanged", "error", err)
			}
			refused = err.Error()
			continue
		}
		refused = ""
		slog.Info("configuration renewed")
	}
}
