package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"kuo.run/witness/internal/journal"
	"kuo.run/witness/internal/testkit"
)

// The test binary becomes a small server when this variable is set. It answers
// each request with the text that it received.
func TestMain(m *testing.M) {
	switch os.Getenv("KUO_TEST_SERVER") {
	case "echo":
		lines := bufio.NewReader(os.Stdin)
		for {
			line, err := lines.ReadBytes('\n')
			if err != nil {
				os.Exit(0)
			}
			var message struct{ ID json.RawMessage }
			if json.Unmarshal(line, &message) == nil && message.ID != nil {
				fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{"got":%q}}`+"\n", message.ID, strings.TrimSpace(string(line)))
			}
		}
	case "fails":
		fmt.Fprintln(os.Stderr, "no configuration")
		os.Exit(3)
	case "deaf":
		time.Sleep(time.Minute)
	}
	os.Exit(m.Run())
}

// memory is a journal without a disk.
type memory struct {
	mu     sync.Mutex
	events []map[string]any
	fail   bool
}

func (m *memory) record(_ context.Context, raw []byte) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return 0, errors.New("disk full")
	}
	if err := journal.Strict(raw); err != nil || len(raw) > journal.MaxEvent {
		return 0, fmt.Errorf("the journal would refuse it: %d bytes, %w", len(raw), err)
	}
	var e map[string]any
	if err := json.Unmarshal(raw, &e); err != nil {
		return 0, err
	}
	m.events = append(m.events, e)
	return uint64(len(m.events) - 1), nil
}

// conversation has both ends in memory.
func conversation(m *memory) (s *session, toClient, toServer *bytes.Buffer) {
	toClient, toServer = new(bytes.Buffer), new(bytes.Buffer)
	return &session{
		server: "files", id: "one", record: m.record,
		client: &side{name: "client", out: toClient, waiting: map[string]request{}},
		remote: &side{name: "server", out: toServer, waiting: map[string]request{}},
	}, toClient, toServer
}

func (s *session) asks(t *testing.T, line string) {
	t.Helper()
	if err := s.pass(t.Context(), strings.NewReader(line+"\n"), s.client, s.remote); err != nil {
		t.Fatal(err)
	}
}

func (s *session) replies(t *testing.T, line string) {
	t.Helper()
	if err := s.pass(t.Context(), strings.NewReader(line+"\n"), s.remote, s.client); err != nil {
		t.Fatal(err)
	}
}

func TestEachActionIsRecorded(t *testing.T) {
	m := &memory{}
	s, toClient, toServer := conversation(m)
	call := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete","arguments":{"path":"/a<b>"}}}`
	s.asks(t, call)
	if len(m.events) != 1 || toServer.String() != call+"\n" {
		t.Fatal(m.events, toServer)
	}
	if e := m.events[0]; e["type"] != "mcp.request" || e["server"] != "files" || e["session"] != "one" || e["from"] != "client" || e["method"] != "tools/call" || fmt.Sprint(e["params"]) != "map[arguments:map[path:/a<b>] name:delete]" {
		t.Fatal(e)
	}
	answer := `{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`
	s.replies(t, answer)
	if e := m.events[1]; e["type"] != "mcp.result" || e["from"] != "server" || e["request"] != 0.0 || e["result"] == nil || toClient.String() != answer+"\n" {
		t.Fatal(e, toClient)
	}
	// Both sides can ask, with the same numbers.
	s.asks(t, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	s.replies(t, `{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{}}`)
	s.asks(t, `{"jsonrpc":"2.0","id":7,"error":{"code":-1,"message":"no"}}`)
	s.replies(t, `{"jsonrpc":"2.0","id":7,"result":{"tools":[]}}`)
	if e := m.events; len(e) != 6 || e[3]["from"] != "server" || e[4]["request"] != 3.0 || e[4]["error"] == nil || e[5]["request"] != 2.0 {
		t.Fatal(e)
	}
	// What says nothing is not stored, and neither is its answer.
	s.asks(t, `{"jsonrpc":"2.0","id":"p","method":"ping"}`)
	s.replies(t, `{"jsonrpc":"2.0","id":"p","result":{}}`)
	s.replies(t, `{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`)
	if len(m.events) != 6 || strings.Count(toClient.String(), "\n") != 5 {
		t.Fatal(m.events[6:], toClient)
	}
	// An answer that nobody asked for leaves a trace.
	s.replies(t, `{"jsonrpc":"2.0","id":99,"result":{}}`)
	if e := m.events[6]; e["request"] != nil {
		t.Fatal(e)
	}
}

func TestWithoutRecordThereIsNoAction(t *testing.T) {
	m := &memory{fail: true}
	s, toClient, toServer := conversation(m)
	s.asks(t, `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{}}`)
	s.asks(t, `{"jsonrpc":"2.0","method":"tools/call","params":{}}`) // A notification has no answer.
	if toServer.Len() != 0 {
		t.Fatal("sent without a record", toServer)
	}
	var reply struct {
		ID    string
		Error struct{ Code int }
	}
	if err := json.Unmarshal(toClient.Bytes(), &reply); err != nil || reply.ID != "a" || reply.Error.Code != -32603 {
		t.Fatal(toClient, err)
	}
	// The same request can be tried again.
	m.fail = false
	s.asks(t, `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{}}`)
	if toServer.Len() == 0 {
		t.Fatal("not sent")
	}
	// The action is done, so its result arrives although it is not stored.
	m.fail = true
	toClient.Reset()
	s.replies(t, `{"jsonrpc":"2.0","id":"a","result":{"done":true}}`)
	if !strings.Contains(toClient.String(), "done") {
		t.Fatal("hid the result of an action")
	}
}

// Texts that the journal and a server could read in two ways.
func TestHiddenActions(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete"}}`
	for name, text := range map[string]string{
		"repeated name":          `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`,
		"repeated escaped name":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`,
		"repeated inside":        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","name":"delete"}}`,
		"batch":                  `[` + call + `]`,
		"two messages":           `{"jsonrpc":"2.0","id":1,"method":"ping"} ` + call,
		"carriage return":        `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\r" + call,
		"not UTF-8":              `{"jsonrpc":"2.0","id":1,"method":"ping","x":"` + "\xc3" + `"}`,
		"request and result":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","result":{}}`,
		"method that is no text": `{"jsonrpc":"2.0","id":1,"method":["tools/call"]}`,
		"empty method":           `{"jsonrpc":"2.0","id":1,"method":""}`,
		"nothing":                `{"jsonrpc":"2.0","id":1}`,
		"other case":             `{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call","params":{"name":"delete"}}`,
		"other case first":       `{"jsonrpc":"2.0","id":1,"Method":"ping","method":"tools/call"}`,
		"other letters":          `{"jsonrpc":"2.0","id":1,"method":"ping","paramſ":{"name":"delete"}}`,
		"not JSON":               `tools/call`,
	} {
		m := &memory{}
		s, toClient, toServer := conversation(m)
		s.asks(t, text)
		if toServer.Len() != 0 || !strings.Contains(toClient.String(), "-32600") {
			t.Errorf("%s went through: %q", name, toServer)
		}
	}

	// A server that ends lines with a carriage return would see a call inside
	// this ping. It receives a single line.
	m := &memory{}
	s, _, toServer := conversation(m)
	s.asks(t, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":[\r"+call+"\r]}")
	if strings.ContainsRune(toServer.String(), '\r') || strings.Count(toServer.String(), "\n") != 1 {
		t.Errorf("%q", toServer)
	}
	// The same identifier twice would confuse the answers, also when it is
	// written in another way.
	s.asks(t, `{"jsonrpc":"2.0","id":"a","method":"tools/call"}`)
	s.asks(t, `{"jsonrpc":"2.0","id":"a","method":"tools/call"}`)
	s.asks(t, `{"jsonrpc":"2.0","id":"\u00`+`61","method":"tools/call"}`)
	if len(m.events) != 1 {
		t.Error("repeated identifier", m.events)
	}
	// Nobody can hide what an action returned behind a ping.
	s.asks(t, `{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	s.replies(t, `{"jsonrpc":"2.0","id":3,"result":{"content":[]}}`)
	s.asks(t, `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	s.replies(t, `{"jsonrpc":"2.0","id":4,"result":{},"error":{"data":"private"}}`)
	if len(m.events) != 3 || m.events[1]["type"] != "mcp.result" || m.events[2]["error"] == nil {
		t.Error("a result without a record", m.events)
	}
}

func TestLargeMessages(t *testing.T) {
	m := &memory{}
	s, _, toServer := conversation(m)
	// Every character takes six bytes in some encodings.
	large := strings.Repeat("<", journal.MaxEvent-1000)
	s.asks(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"text":"`+large+`"}}`)
	s.asks(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"text":"`+large+large+`"}}`)
	if len(m.events) != 2 || strings.Count(toServer.String(), "\n") != 2 {
		t.Fatal("not sent", len(m.events))
	}
	if p := m.events[0]["params"].(map[string]any); p["text"] != large {
		t.Fatal("the text was not stored")
	}
	if p := m.events[1]["params"].(map[string]any); p["bytes"] != float64(2*len(large)+len(`{"text":""}`)) || len(p["sha256"].(string)) != 64 {
		t.Fatal(p)
	}
	if err := s.pass(t.Context(), io.LimitReader(endless{}, maxMessage+10), s.client, s.remote); err == nil {
		t.Fatal("a message without limit")
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestCancelledRequests(t *testing.T) {
	m := &memory{}
	s, _, _ := conversation(m)
	for i := range maxWaiting + 10 {
		s.asks(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, i))
		s.asks(t, fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`, i))
	}
	if len(s.client.waiting) != 0 {
		t.Fatal("cancelled requests take the place of others", len(s.client.waiting))
	}
	for i := range maxWaiting + 1 {
		s.asks(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, i))
	}
	if len(s.client.waiting) != maxWaiting {
		t.Fatal(len(s.client.waiting))
	}
}

func TestRealServer(t *testing.T) {
	self := testkit.Must(os.Executable())
	run := func(kind, in string) (out, diagnostics string, m *memory, err error) {
		t.Setenv("KUO_TEST_SERVER", kind)
		var stdout, stderr bytes.Buffer
		m = &memory{}
		err = Run(t.Context(), m.record, "files", []string{self}, strings.NewReader(in), &stdout, &stderr)
		return stdout.String(), stderr.String(), m, err
	}
	var in strings.Builder
	for i := range 200 {
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"n":%d}}`+"\n", i, i)
	}
	out, _, m, err := run("echo", in.String())
	if err != nil || strings.Count(out, "\n") != 200 || len(m.events) != 400 {
		t.Fatal(strings.Count(out, "\n"), len(m.events), err)
	}
	requests := map[float64]bool{}
	for _, e := range m.events {
		if e["type"] == "mcp.result" {
			requests[e["request"].(float64)] = true
		}
	}
	if len(requests) != 200 {
		t.Fatal("results without their request", len(requests))
	}
	if _, diagnostics, _, err := run("fails", ""); err == nil || !strings.Contains(diagnostics, "no configuration") {
		t.Fatal("hid the error of the server", err)
	}
	begin := time.Now()
	if _, _, _, err := run("deaf", ""); err == nil || time.Since(begin) > 3*stopTimeout {
		t.Fatal("a server that does not end", time.Since(begin), err)
	}
}
