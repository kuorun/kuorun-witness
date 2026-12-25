package testkit

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// S3 answers the requests of the real Amazon S3 client from memory, with the
// conditions of a write.
type S3 struct {
	Client *s3.Client

	Down     atomic.Bool // The connection breaks.
	Silent   atomic.Bool // No answer arrives before the client gives up.
	ReadOnly atomic.Bool // Writes are refused.
	Deaf     atomic.Bool // Writes are done and their answers are lost.
	Writes   atomic.Int64

	mu      sync.Mutex
	objects map[string][]byte
}

// NewS3 creates an empty bucket.
func NewS3() *S3 {
	s := &S3{objects: map[string][]byte{}}
	s.Client = s3.NewFromConfig(aws.Config{Region: "eu-central-1", Credentials: aws.AnonymousCredentials{}, RetryMaxAttempts: 1, HTTPClient: roundTrip(s.answer)})
	return s
}

// Set replaces everything that is stored, as when a bucket is restored.
func (s *S3) Set(objects map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects = objects
}

// Objects returns a copy of everything that is stored.
func (s *S3) Objects() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	objects := map[string][]byte{}
	for key, data := range s.objects {
		objects[key] = data
	}
	return objects
}

func (s *S3) answer(r *http.Request) (*http.Response, error) {
	if s.Down.Load() {
		return nil, io.ErrUnexpectedEOF
	}
	if s.Silent.Load() {
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reply := func(code int, etag string, body []byte) (*http.Response, error) {
		h := http.Header{"Content-Type": {"application/xml"}}
		if etag != "" {
			h.Set("ETag", etag)
		}
		return &http.Response{StatusCode: code, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	}
	refuse := func(code int, name string) (*http.Response, error) {
		return reply(code, "", fmt.Appendf(nil, "<Error><Code>%s</Code><Message>refused</Message></Error>", name))
	}
	tag := func(data []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(data)) }
	key := r.URL.Host + r.URL.Path
	current, exists := s.objects[key]
	switch r.Method {
	case http.MethodGet:
		if !exists {
			return refuse(http.StatusNotFound, "NoSuchKey")
		}
		return reply(http.StatusOK, tag(current), current)
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		// The client adds the checksum after the data.
		if n, err := strconv.Atoi(r.Header.Get("X-Amz-Decoded-Content-Length")); err == nil {
			_, chunk, _ := bytes.Cut(data, []byte("\r\n"))
			data = chunk[:n]
		}
		if s.ReadOnly.Load() {
			return refuse(http.StatusForbidden, "AccessDenied")
		}
		if r.Header.Get("If-None-Match") == "*" && exists || r.Header.Get("If-Match") != "" && (!exists || r.Header.Get("If-Match") != tag(current)) {
			return refuse(http.StatusPreconditionFailed, "PreconditionFailed")
		}
		if r.Header.Get("If-None-Match") == "" && r.Header.Get("If-Match") == "" {
			return refuse(http.StatusBadRequest, "UnconditionalWrite")
		}
		s.objects[key] = data
		s.Writes.Add(1)
		if s.Deaf.Load() {
			return nil, io.ErrUnexpectedEOF
		}
		return reply(http.StatusOK, tag(data), nil)
	}
	return refuse(http.StatusMethodNotAllowed, "MethodNotAllowed")
}
