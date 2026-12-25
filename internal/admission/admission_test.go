package admission

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kuo.run/witness/internal/testkit"
)

func TestBackpressure(t *testing.T) {
	for _, limit := range []string{"0", "257", "many"} {
		if _, err := New(limit); err == nil {
			t.Fatal("accepted the limit", limit)
		}
	}
	g := testkit.Must(New("1"))
	entered, finish := make(chan struct{}), make(chan struct{})
	h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { close(entered); <-finish; w.WriteHeader(200) }))
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- testkit.Post(h, "") }()
	<-entered
	busy := testkit.Post(h, "")
	close(finish)
	if busy.Code != 503 || busy.Header().Get("Retry-After") != "1" || (<-first).Code != 200 || g.busy.Load() != 1 || len(g.slots) != 0 {
		t.Fatal("workload admission")
	}
}

// Unfinished uploads hold their own connection and never a slot.
func TestSlowUploads(t *testing.T) {
	g := testkit.Must(New("2"))
	srv := httptest.NewServer(g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != "whole" {
			t.Error("incomplete body", string(body), err)
		}
	})))
	defer srv.Close()
	var slow []net.Conn
	for range 20 {
		c := testkit.Must(net.Dial("tcp", srv.Listener.Addr().String()))
		defer c.Close()
		fmt.Fprint(c, "POST /add-checkpoint HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\npart")
		slow = append(slow, c)
	}
	testkit.Eventually(t, "uploads", func() bool { return len(g.uploads) == len(slow) })
	start := time.Now()
	reply := testkit.Must(http.Post(srv.URL+"/add-checkpoint", "text/plain", strings.NewReader("whole")))
	reply.Body.Close()
	if reply.StatusCode != 200 || time.Since(start) > uploadTime/2 {
		t.Fatal("blocked by other uploads", reply.StatusCode, time.Since(start))
	}
	answer := make([]byte, 64)
	slow[0].SetReadDeadline(time.Now().Add(2 * uploadTime))
	if n, _ := slow[0].Read(answer); !strings.HasPrefix(string(answer[:n]), "HTTP/1.1 408") {
		t.Fatalf("%q", answer[:n])
	}
	testkit.Eventually(t, "end of the uploads", func() bool { return len(g.uploads) == 0 })
	if large := testkit.Post(g.Wrap(http.NotFoundHandler()), strings.Repeat("x", 65<<10)); large.Code != 413 {
		t.Fatal("size", large.Code)
	}
}

// Processing may take longer than the upload.
func TestSlowProcessing(t *testing.T) {
	g := testkit.Must(New(""))
	srv := httptest.NewServer(g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			t.Error("cancelled", r.Context().Err())
		case <-time.After(uploadTime + 500*time.Millisecond):
		}
	})))
	defer srv.Close()
	reply := testkit.Must(http.Post(srv.URL+"/add-checkpoint", "text/plain", strings.NewReader("whole")))
	reply.Body.Close()
	if reply.StatusCode != 200 {
		t.Fatal(reply.StatusCode)
	}
}

// Uploads without a token cannot take the places of the clients.
func TestUploadsOfClients(t *testing.T) {
	g := testkit.Must(New(""))
	g.Known = func(r *http.Request) bool { return r.Header.Get("Authorization") == "client" }
	h := g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	send := func(authorization string) int {
		r := httptest.NewRequest(http.MethodPost, "/add-checkpoint", strings.NewReader("whole"))
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for range cap(g.uploads) {
		g.uploads <- struct{}{}
	}
	if anyone, client := send(""), send("client"); anyone != 503 || client != 200 {
		t.Fatal(anyone, client)
	}
	for range cap(g.known) {
		g.known <- struct{}{}
	}
	<-g.uploads
	if anyone, client := send(""), send("client"); anyone != 200 || client != 503 {
		t.Fatal(anyone, client)
	}
}
