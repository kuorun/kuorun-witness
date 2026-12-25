// Package submission sends the checkpoints of a log to its witnesses, as in
// C2SP tlog-witness.
package submission

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kuo.run/witness/internal/config"
)

const maxReply = 64 << 10

// Client submits checkpoints. A connection for each submission also proves that
// the witness can be reached. Redirects and proxy variables are ignored.
type Client struct {
	timeout   time.Duration
	transport *http.Transport
	http      *http.Client
}

// NewClient gives each submission a time, which includes the second attempt.
func NewClient(timeout time.Duration) *Client {
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: timeout}
	return &Client{timeout, transport, &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Request is one checkpoint for one witness.
type Request struct {
	URL        string // From Address.
	Token      string // Client token, when the witness asks for one.
	Known      uint64 // Size that the witness has signed, as far as the caller knows.
	Size       uint64
	Checkpoint string
	// Proof builds the consistency proof from an earlier size.
	Proof func(old uint64) ([][]byte, error)
}

// Reply is what a witness answered.
type Reply struct {
	Size       uint64 // Size that the witness has now, as far as it is known.
	Signatures string // Cosignature lines.
	// Took is the time that the witness needed, without its distance: from the
	// end of the request to the first byte of the answer, minus one round trip.
	Took time.Duration
}

// Submit sends one checkpoint. When the witness names another size, the proof
// is built from there and sent at once.
func (c *Client) Submit(ctx context.Context, r Request) (Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	old := r.Known
	if old > r.Size {
		old = 0 // What it said earlier may have changed, so it is asked again.
	}
	for range 2 {
		if old > r.Size {
			return Reply{Size: old}, fmt.Errorf("the witness has %d entries and the log %d", old, r.Size)
		}
		proof, err := r.Proof(old)
		if err != nil {
			return Reply{Size: old}, err
		}
		status, body, took, err := c.post(ctx, r, old, proof)
		switch {
		case err != nil:
			return Reply{Size: old}, err
		case status == http.StatusOK && strings.HasPrefix(body, "— "):
			return Reply{r.Size, body, took}, nil
		case status == http.StatusOK:
			return Reply{Size: old}, errors.New("reply without a cosignature")
		case status != http.StatusConflict:
			return Reply{Size: old}, fmt.Errorf("status %d", status)
		}
		has, err := strconv.ParseUint(strings.TrimSuffix(body, "\n"), 10, 64)
		if err != nil {
			return Reply{Size: old}, errors.New("conflict without a size")
		}
		old = has
	}
	return Reply{Size: old}, errors.New("the size of the witness keeps changing")
}

func (c *Client) post(ctx context.Context, r Request, old uint64, proof [][]byte) (int, string, time.Duration, error) {
	var body strings.Builder
	fmt.Fprintf(&body, "old %d\n", old)
	for _, hash := range proof {
		fmt.Fprintln(&body, base64.StdEncoding.EncodeToString(hash))
	}
	body.WriteString("\n" + r.Checkpoint)
	var watch clock
	// Only measures times.
	// nosemgrep: go.lang.security.audit.net.dynamic-httptrace-clienttrace.dynamic-httptrace-clienttrace
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, watch.trace()), http.MethodPost, r.URL, strings.NewReader(body.String()))
	if err != nil {
		return 0, "", 0, err
	}
	req.Header.Set("Content-Type", "text/plain")
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	reply, err := c.http.Do(req)
	if err != nil {
		return 0, "", 0, err
	}
	defer reply.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(reply.Body, maxReply))
	return reply.StatusCode, string(answer), watch.took(), err
}

// Address turns the prefix of a witness into the address of its submissions. It
// needs HTTPS, except for a loopback IP address in staging.
func Address(stage, prefix string) (string, error) {
	u, err := url.Parse(prefix)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("invalid address")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	local := stage == config.Staging && u.Scheme == "http" && err == nil && ip.IsLoopback()
	if u.Scheme != "https" && !local {
		return "", errors.New("the address needs HTTPS")
	}
	return u.JoinPath("add-checkpoint").String(), nil
}
