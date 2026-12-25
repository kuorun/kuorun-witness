package loglist

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kuo.run/witness/internal/config"
)

const (
	fetchTimeout = 30 * time.Second
	maxSize      = 8 << 20

	// How often a list is read. Its server may ask for more with Cache-Control.
	readEvery  = 15 * time.Minute
	readAtMost = time.Minute
)

var maxAge = regexp.MustCompile(`(?:^|[\s,])max-age=([0-9]{1,9})(?:$|[\s,])`)

// Source is a list at an HTTPS address or in a local file.
type Source struct {
	address string
	client  *http.Client
	etag    string
	// Logs are the entries of the last successful read, and Skipped how many
	// of them could not be used.
	Logs    []Log
	Skipped int
	// Read is the time of the last successful read.
	Read time.Time
	// Every is the time until the next one.
	Every time.Duration
}

// Sources validates the value of KUO_LOG_LISTS, a list of addresses and
// absolute paths separated by spaces.
func Sources(stage, lists string) ([]*Source, error) {
	// A redirect or a proxy variable never changes where a list comes from.
	client := &http.Client{
		Timeout:       fetchTimeout,
		Transport:     &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var sources []*Source
	for _, address := range strings.Fields(lists) {
		if !filepath.IsAbs(address) {
			u, err := url.Parse(address)
			local := err == nil && stage == config.Staging && u.Scheme == "http" && u.Hostname() == "127.0.0.1"
			if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && !local {
				return nil, errors.New("KUO_LOG_LISTS needs HTTPS addresses or absolute paths")
			}
		}
		sources = append(sources, &Source{address: address, client: client, Every: readEvery})
	}
	return sources, nil
}

// Name is the address or the path of the list.
func (s *Source) Name() string { return s.address }

// Refresh reads the list again. After an error the previous entries remain.
func (s *Source) Refresh(ctx context.Context) error {
	data, etag, err := s.load(ctx)
	if err != nil {
		return err
	}
	if data != nil {
		logs, skipped, err := Parse(data)
		if err != nil {
			return err
		}
		s.Logs, s.Skipped, s.etag = logs, skipped, etag
	}
	s.Read = time.Now()
	return nil
}

// load returns no data when the list has not changed.
func (s *Source) load(ctx context.Context) (data []byte, etag string, err error) {
	if filepath.IsAbs(s.address) {
		f, err := os.Open(s.address)
		if err != nil {
			return nil, "", err
		}
		defer f.Close()
		data, err = bounded(f)
		return data, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.address, nil)
	if err != nil {
		return nil, "", err
	}
	if s.etag != "" {
		req.Header.Set("If-None-Match", s.etag)
	}
	reply, err := s.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer reply.Body.Close()
	s.Every = every(reply.Header.Get("Cache-Control"))
	switch reply.StatusCode {
	case http.StatusNotModified:
		if s.etag != "" {
			return nil, s.etag, nil
		}
	case http.StatusOK:
		data, err = bounded(reply.Body)
		return data, reply.Header.Get("ETag"), err
	}
	return nil, "", errors.New("unexpected reply: " + reply.Status)
}

// every follows the time that the server gives to its reply, within limits.
func every(cacheControl string) time.Duration {
	age := maxAge.FindStringSubmatch(cacheControl)
	if age == nil {
		return readEvery
	}
	seconds, _ := strconv.Atoi(age[1])
	return min(max(time.Duration(seconds)*time.Second, readAtMost), readEvery)
}

func bounded(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err == nil && len(data) > maxSize {
		err = errors.New("list too large")
	}
	if err == nil && len(data) == 0 {
		err = errors.New("empty list")
	}
	return data, err
}
