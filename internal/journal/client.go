package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// DefaultListen is where a journal waits for records.
const DefaultListen = "127.0.0.1:8090"

// Local checks an address of this host, the only place where a journal listens.
func Local(address string) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || addr.Port() == 0 || !addr.Addr().IsLoopback() {
		return errors.New("KUO_JOURNAL_LISTEN must be a loopback IP:port")
	}
	return nil
}

// Client adds records to the journal of this host.
type Client struct {
	url, token string
	http       http.Client
}

// Connect reads the token from its file.
func Connect(address, tokenPath string) (*Client, error) {
	if err := Local(address); err != nil {
		return nil, err
	}
	if tokenPath == "" {
		return nil, errors.New("set KUO_JOURNAL_TOKEN to the token file of the journal")
	}
	token, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, err
	}
	// Local made sure that it does not leave this computer.
	records := url.URL{Scheme: "http", Host: address, Path: "/records"}
	return &Client{records.String(), strings.TrimSpace(string(token)), http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{MaxIdleConnsPerHost: 4, IdleConnTimeout: 20 * time.Second},
	}}, nil
}

// Add returns once the event is stored.
func (c *Client) Add(ctx context.Context, event []byte) (Receipt, error) {
	var r Receipt
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(event))
	if err != nil {
		return r, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	reply, err := c.http.Do(req)
	if err != nil {
		return r, err
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(io.LimitReader(reply.Body, 4<<10))
	if err != nil {
		return r, err
	}
	if reply.StatusCode != http.StatusCreated {
		return r, fmt.Errorf("the journal refused the record: %s", strings.TrimSpace(string(body)))
	}
	return r, json.Unmarshal(body, &r)
}
