// Package gateway forwards submissions to one witness on a private address.
// It applies the same client limits, holds no signing key and keeps no state.
package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kuo.run/witness/internal/admission"
	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/limits"
	"kuo.run/witness/internal/transport"
)

const (
	forwardTimeout = 9 * time.Second
	probeTimeout   = 2 * time.Second
	maxReply       = 1 << 20

	readTimeout     = 3 * time.Second
	readConnections = 4
	maxReads        = 64
)

// Gateway is the public side of a managed witness. A TLS proxy in front of it
// must preserve the original Host.
type Gateway struct {
	http.Handler
	quota          *limits.Quota
	link           *transport.Link
	witness        string // Base URL, fixed for the life of the process.
	client, prober *http.Client
	reader         *http.Client
	reads          chan struct{} // Simultaneous reads of checkpoints.
}

// Open connects to a witness by static private address. The target never comes
// from a request, a redirect, a name server or a proxy variable.
func Open(cfg config.Config, addr, certificates string) (*Gateway, error) {
	target, err := netip.ParseAddrPort(addr)
	if err != nil || target.Port() == 0 || target.Addr().Zone() != "" || !(target.Addr().IsPrivate() || target.Addr().IsLoopback()) {
		return nil, errors.New("expected static private IP:port")
	}
	link, err := transport.Open(certificates)
	if err != nil {
		return nil, err
	}
	gate, err := admission.New(cfg.Inflight)
	if err != nil {
		return nil, err
	}
	quota, err := limits.Load(cfg)
	if err != nil {
		return nil, err
	}
	if !quota.HasClients() && quota.Public() == nil {
		return nil, errors.New("gateway requires KUO_CLIENTS or KUO_LOG_LISTS")
	}
	if cfg.Clients != "" && !quota.HasClients() { // They also name its host.
		return nil, errors.New("the file of KUO_CLIENTS does not exist")
	}
	quota.SetShare(gate.Share())
	stay := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	g := &Gateway{
		quota:   quota,
		link:    link,
		witness: "https://" + target.String(),
		client:  &http.Client{Timeout: forwardTimeout, Transport: link.RoundTripper(gate.Slots()), CheckRedirect: stay},
		// Probes have their own connections. Client traffic must not delay them.
		prober: &http.Client{Timeout: probeTimeout, Transport: link.RoundTripper(2), CheckRedirect: stay},
		reader: &http.Client{Timeout: readTimeout, Transport: link.RoundTripper(readConnections), CheckRedirect: stay},
		reads:  make(chan struct{}, maxReads),
	}
	gate.Ready = g.ready
	gate.Known = quota.Known
	gate.Revision = quota.Revision
	gate.Expiry = link.Expiry

	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-checkpoint", g.forward)
	if cfg.Reads {
		mux.HandleFunc("GET /{log}/checkpoint", g.read)
	}
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, quota.Metrics()) })
	g.Handler = gate.Wrap(quota.Wrap(mux))
	if file := quota.File(); file != nil { // Only staging accepts limits without a name.
		g.Handler = requireHost(file.Hostname(), g.Handler)
	}
	return g, nil
}

// ready reports whether the witness is ready and applies the same limits. The
// probe carries no client credential and consumes no quota.
func (g *Gateway) ready(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.witness+"/readyz", nil)
	if err != nil {
		return false
	}
	reply, err := g.prober.Do(req)
	if err != nil {
		return false
	}
	defer reply.Body.Close()
	expected := g.quota.Revision()
	return reply.StatusCode == http.StatusNoContent && (expected == "" || reply.Header.Get("X-Kuorun-Configuration") == expected)
}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, g.witness+"/add-checkpoint", bytes.NewReader(body))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if token := r.Header.Get("Authorization"); token != "" {
		req.Header.Set("Authorization", token)
	}
	req.Header.Set("Content-Type", "text/plain")
	reply, err := g.client.Do(req)
	if err != nil {
		// The witness may have accepted the update. The client learns the
		// current size from the 409 of its next attempt.
		w.Header().Set("Retry-After", "1")
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			w.WriteHeader(http.StatusGatewayTimeout)
		} else {
			w.WriteHeader(http.StatusBadGateway)
		}
		return
	}
	defer reply.Body.Close()
	relay(w, reply)
}

var digest = regexp.MustCompile("^[0-9a-f]{64}$")

// read passes on a checkpoint that anyone may see. It has its own connections,
// so readers never take the place of a submission. A cache in front of the
// gateway should answer most of them.
func (g *Gateway) read(w http.ResponseWriter, r *http.Request) {
	log := r.PathValue("log")
	if !digest.MatchString(log) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	unavailable := func() {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	select {
	case g.reads <- struct{}{}:
		defer func() { <-g.reads }()
	default:
		unavailable()
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, g.witness+"/"+log+"/checkpoint", nil)
	if err != nil {
		unavailable()
		return
	}
	if known := r.Header.Get("If-None-Match"); known != "" {
		req.Header.Set("If-None-Match", known)
	}
	reply, err := g.reader.Do(req)
	if err != nil {
		unavailable()
		return
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(io.LimitReader(reply.Body, maxReply+1))
	if err != nil || len(body) > maxReply {
		unavailable()
		return
	}
	switch reply.StatusCode {
	case http.StatusOK, http.StatusNotModified, http.StatusNotFound:
	default:
		unavailable()
		return
	}
	for _, name := range []string{"Access-Control-Allow-Origin", "Cache-Control", "Content-Type", "ETag", "X-Content-Type-Options"} {
		if value := reply.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(reply.StatusCode)
	w.Write(body)
}

// relay copies only the statuses and headers of the protocol.
func relay(w http.ResponseWriter, reply *http.Response) {
	switch reply.StatusCode {
	case 200, 400, 401, 403, 404, 409, 413, 422, 429, 500, 503:
	default:
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, maxReply+1))
	if err != nil || len(body) > maxReply {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	contentType := "text/plain"
	if reply.StatusCode == http.StatusConflict && reply.Header.Get("Content-Type") == "text/x.tlog.size" {
		contentType = "text/x.tlog.size"
	}
	w.Header().Set("Content-Type", contentType)
	if reply.StatusCode == http.StatusTooManyRequests || reply.StatusCode == http.StatusServiceUnavailable {
		if after, err := strconv.Atoi(reply.Header.Get("Retry-After")); err == nil && after > 0 && after <= 60 {
			w.Header().Set("Retry-After", strconv.Itoa(after))
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(reply.StatusCode)
	w.Write(body)
}

// Changed reports a new limits file, which Reload can then apply.
func (g *Gateway) Changed() bool { return g.quota.Changed() }

// Reload applies new limits and certificates. Nothing changes unless both are
// valid.
func (g *Gateway) Reload() error {
	if err := g.link.Check(); err != nil {
		return err
	}
	if err := g.quota.Reload(nil); err != nil {
		return err
	}
	if err := g.link.Reload(); err != nil {
		return err
	}
	g.client.CloseIdleConnections()
	g.prober.CloseIdleConnections()
	g.reader.CloseIdleConnections()
	return nil
}

// requireHost refuses submissions meant for another witness.
func requireHost(host string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && !strings.EqualFold(strings.TrimSuffix(r.Host, ":443"), host) {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}
