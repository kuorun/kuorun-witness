package witness

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
)

// The protocol allows a delay of one hour. A copy may be used for a minute,
// and for most of an hour while the witness does not answer.
const publicCache = "public, max-age=60, stale-while-revalidate=60, stale-if-error=3000"

// publication is the last cosigned checkpoint in memory. Reading it needs
// neither the disk nor the turn of the writer.
type publication struct {
	raw  []byte
	etag string
}

func publish(raw []byte) *publication {
	return &publication{raw, fmt.Sprintf(`"%x"`, sha256.Sum256(raw))}
}

// servePublic answers the read path of the C2SP tlog-witness protocol for
// anyone. Caches and browsers can use the reply.
func (w *writer) servePublic(out http.ResponseWriter, r *http.Request) {
	s := w.byDigest(r.PathValue("log"))
	h := out.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("X-Content-Type-Options", "nosniff")
	if s != nil {
		if p := s.published.Load(); p != nil {
			h.Set("Cache-Control", publicCache)
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("ETag", p.etag)
			if strings.Contains(r.Header.Get("If-None-Match"), p.etag) {
				out.WriteHeader(http.StatusNotModified)
				return
			}
			out.Write(p.raw)
			return
		}
		if s.closed.Load() {
			// It may have been cosigned before, so this is not a 404.
			out.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	h.Set("Cache-Control", "public, max-age=60")
	out.WriteHeader(http.StatusNotFound)
}

func (w *writer) byDigest(digest string) *store {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.byHash[digest]
}

// serveLocal reads the checkpoint from the volumes and verifies it again. It
// is meant for an observer on this host.
func (w *writer) serveLocal(out http.ResponseWriter, r *http.Request) {
	out.Header().Set("Cache-Control", "no-store")
	out.Header().Set("Content-Type", "text/plain")
	out.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet { // The pattern also matches HEAD.
		out.Header().Set("Allow", "GET")
		out.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s := w.byDigest(r.PathValue("log"))
	if s == nil {
		out.WriteHeader(http.StatusNotFound)
		return
	}
	checkpoint, err := s.verified(r.Context())
	switch {
	case err != nil:
		out.WriteHeader(http.StatusServiceUnavailable)
	case checkpoint == nil:
		out.WriteHeader(http.StatusNotFound)
	default:
		out.Write(checkpoint)
	}
}

func (s *store) verified(ctx context.Context) ([]byte, error) {
	raw, err := s.latest(ctx)
	if err != nil {
		return nil, err
	}
	if s.breaker.kind() == integrityFault {
		return nil, errUnavailable
	}
	if len(raw) == 0 {
		return nil, nil
	}
	c, err := s.verify(raw)
	if err != nil {
		if s.acquire(ctx) == nil {
			s.fail(err)
			s.release()
		}
		return nil, err
	}
	return c.raw, nil
}
