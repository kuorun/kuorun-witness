package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/testkit"
	"kuo.run/witness/internal/witness"
)

func TestGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := make(chan string, 1)
	entered, finish, stopping := make(chan struct{}), make(chan struct{}), make(chan struct{})
	srv := &http.Server{Addr: "127.0.0.1:0", BaseContext: func(l net.Listener) context.Context {
		address <- l.Addr().String()
		return context.Background()
	}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-finish:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
			return
		}
	})}
	srv.RegisterOnShutdown(func() { close(stopping) })
	done := make(chan error, 1)
	go func() { done <- serve(ctx, srv, 0) }()
	var addr string
	select {
	case addr = <-address:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("listener timeout")
	}
	result := make(chan int, 1)
	go func() {
		client := http.Client{Timeout: 5 * time.Second}
		res, err := client.Post("http://"+addr+"/add-checkpoint", "text/plain", nil)
		if err != nil {
			result <- 0
			return
		}
		defer res.Body.Close()
		result <- res.StatusCode
	}()
	select {
	case <-entered:
		cancel()
	case <-ctx.Done():
		t.Fatal("request timeout")
	}
	select {
	case <-stopping:
	case <-time.After(3 * time.Second):
		close(finish)
		t.Fatal("shutdown timeout")
	}
	select {
	case <-done:
		close(finish)
		t.Fatal("exited before request finished")
	default:
	}
	close(finish)
	if status := <-result; status != http.StatusNoContent {
		t.Fatalf("request interrupted: %d", status)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServiceManager(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n")
	socket := testkit.Must(net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"}))
	defer socket.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	t.Setenv("WATCHDOG_USEC", "2000000")
	read := func() string {
		b := make([]byte, 64)
		socket.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := socket.Read(b)
		if err != nil {
			return err.Error()
		}
		return string(b[:n])
	}
	listener := testkit.Must(net.Listen("tcp", "127.0.0.1:0"))
	cfg, root := testkit.Config(), t.TempDir()
	cfg.Listen = listener.Addr().String()
	listener.Close()
	log := testkit.NewLog(cfg.Log)
	testkit.Must(custody.CreateHybrid(cfg.Deployment, root, "atlas", log.Key))
	w := testkit.Must(witness.Open(witness.Options{Config: cfg, Root: root}))
	defer w.Close()
	if testkit.Post(w, log.First()).Code != 200 {
		t.Fatal("initial write")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, newServer(cfg.Listen, w), 0) }()
	if got := read(); got != "READY=1" {
		t.Fatal(got)
	}
	if err := Probe(cfg, "readyz"); err != nil {
		t.Fatal(err)
	}
	if err := witness.Drain(root); err != nil {
		t.Fatal(err)
	}
	if Probe(cfg, "readyz") == nil || Probe(cfg, "livez") != nil {
		t.Fatal("container health check")
	}
	alive, stop := context.WithCancel(ctx)
	go watchdog(alive, w.Stalled)
	if got := read(); got != "WATCHDOG=1" {
		t.Fatal(got)
	}
	stop()
	cancel()
	testkit.Eventually(t, "stop notice", func() bool { return read() == "STOPPING=1" })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type renewed struct {
	http.Handler
	reloads chan error // What each attempt answers.
}

func (r renewed) Reload() error { return <-r.reloads }

// New limits apply by themselves, and refused ones are tried again.
func TestLimitsRenewThemselves(t *testing.T) {
	before := checkInterval
	checkInterval = time.Millisecond
	defer func() { checkInterval = before }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	service := renewed{reloads: make(chan error)}
	var changed atomic.Bool
	go func() { defer close(done); renew(ctx, service, changed.Load) }()
	select {
	case service.reloads <- nil:
		t.Fatal("renewed without a change")
	case <-time.After(20 * time.Millisecond):
	}
	changed.Store(true)
	for range 3 {
		select {
		case service.reloads <- errors.New("invalid limits file"):
		case <-time.After(5 * time.Second):
			t.Fatal("not tried again")
		}
	}
	changed.Store(false)
	cancel()
	for {
		select {
		case service.reloads <- nil:
			continue
		case <-done:
			return
		}
	}
}

func TestStalledProcessLosesWatchdog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n")
	socket := testkit.Must(net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"}))
	defer socket.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	t.Setenv("WATCHDOG_USEC", "2000000")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchdog(ctx, func() bool { return true })
	socket.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	if n, err := socket.Read(make([]byte, 64)); err == nil {
		t.Fatal("supervisor kept a stalled process", n)
	}
}
