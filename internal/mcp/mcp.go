// Package mcp stands between a program and a server of the Model Context
// Protocol, and records every message that asks for something before the other
// side sees it. What cannot be recorded does not go through.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"kuo.run/witness/internal/journal"
)

const (
	maxMessage  = 32 << 20
	maxWaiting  = 4096 // Requests without an answer.
	stopTimeout = 5 * time.Second
)

// quiet are the messages that say nothing about what a program does.
var quiet = map[string]bool{"ping": true, "notifications/progress": true, "notifications/message": true}

// Recorder stores an event and returns its number.
type Recorder func(ctx context.Context, event []byte) (uint64, error)

// event is what a record contains.
type event struct {
	Type    string          `json:"type"`
	Server  string          `json:"server"`
	Session string          `json:"session"`
	From    string          `json:"from"`
	Method  string          `json:"method,omitempty"`
	Request *uint64         `json:"request,omitempty"` // Record that a result answers.
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// side is one end of the conversation.
type side struct {
	name string
	mu   sync.Mutex
	out  io.Writer
	// waiting has the requests of this side without an answer, by identifier.
	waiting map[string]request
}

// request is one that waits for its answer.
type request struct {
	quiet  bool
	record *uint64
}

func (s *side) send(message []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.out.Write(append(message, '\n'))
	return err
}

type session struct {
	server, id     string
	record         Recorder
	client, remote *side
}

// Run starts a server and passes messages in both directions until one of them
// ends. The server keeps the error output of this process.
func Run(ctx context.Context, record Recorder, name string, command []string, in io.Reader, out, diagnostics io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The person who starts this process writes the command. No request reaches it.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stderr = diagnostics
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopTimeout
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s := &session{
		server: name, id: rand.Text(), record: record,
		client: &side{name: "client", out: out, waiting: map[string]request{}},
		remote: &side{name: "server", out: stdin, waiting: map[string]request{}},
	}
	go func() {
		if err := s.pass(ctx, in, s.client, s.remote); err != nil {
			slog.Error("messages of the client", "error", err)
		}
		stdin.Close() // The server ends when nobody can ask anything else.
		time.AfterFunc(stopTimeout, cancel)
	}()
	err = s.pass(ctx, stdout, s.remote, s.client)
	if err != nil {
		cancel()
	}
	if ended := cmd.Wait(); err == nil {
		err = ended
	}
	return err
}

// pass reads the messages of one side and gives them to the other.
func (s *session) pass(ctx context.Context, in io.Reader, from, to *side) error {
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(r)
		if len(bytes.TrimSpace(line)) > 0 {
			if err := s.message(ctx, line, from, to); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > maxMessage {
			return nil, errors.New("message too long")
		}
		line = append(line, part...)
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

func (s *session) message(ctx context.Context, line []byte, from, to *side) error {
	// Two parsers must never see two messages in the same text, so one that can
	// be read in another way does not go through.
	var fields map[string]json.RawMessage
	err := journal.Strict(line)
	if err == nil {
		err = json.Unmarshal(line, &fields)
	}
	var method string
	if raw, ok := fields["method"]; ok && err == nil {
		err = json.Unmarshal(raw, &method)
		if err == nil && method == "" {
			err = errors.New("empty method")
		}
	}
	_, result := fields["result"]
	_, failed := fields["error"]
	if err == nil && method == "" && !result && !failed {
		err = errors.New("neither a request nor a result")
	}
	if err == nil && method != "" && (result || failed) {
		err = errors.New("a request and a result at once")
	}
	if err == nil {
		err = otherWriting(fields)
	}
	if err != nil {
		slog.Warn("message refused", "from", from.name, "error", err)
		if from == s.client {
			return from.send(refusal(nil, -32600, "message refused: "+err.Error()))
		}
		return nil
	}
	// The other side receives the text that was reviewed, in one line.
	var text bytes.Buffer
	if err := json.Compact(&text, line); err != nil {
		return err
	}
	id := identifier(fields["id"])
	if method == "" {
		return s.answer(ctx, text.Bytes(), fields, id, from, to)
	}
	return s.request(ctx, text.Bytes(), fields, method, id, from, to)
}

func (s *session) request(ctx context.Context, text []byte, fields map[string]json.RawMessage, method, id string, from, to *side) error {
	hasID := id != "" && id != "null"
	refuse := func(reason string, err error) error {
		slog.Error("request refused", "method", method, "error", err)
		if !hasID {
			return nil
		}
		return from.send(refusal(fields["id"], -32603, reason))
	}
	if hasID && !from.expect(id, quiet[method]) {
		return refuse("too many requests without an answer, or a repeated identifier", errors.New("not expected"))
	}
	if !quiet[method] {
		index, err := s.store(ctx, event{Type: "mcp.request", From: from.name, Method: method, Params: fields["params"]})
		if err != nil {
			from.forget(id)
			return refuse("the action could not be recorded, so it was not done", err)
		}
		if hasID {
			from.recorded(id, index)
		}
	}
	if method == "notifications/cancelled" {
		// It may never have an answer. A late one is recorded on its own.
		var cancelled struct {
			ID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(fields["params"], &cancelled) == nil {
			from.forget(identifier(cancelled.ID))
		}
	}
	return to.send(text)
}

func (s *session) answer(ctx context.Context, text []byte, fields map[string]json.RawMessage, id string, from, to *side) error {
	asked := to.answered(id)
	// The answer of a ping is empty. Anything else is worth a record.
	if asked.quiet && fields["error"] == nil && compact(fields["result"]) == "{}" {
		return to.send(text)
	}
	_, err := s.store(ctx, event{Type: "mcp.result", From: from.name, Request: asked.record, Result: fields["result"], Error: fields["error"]})
	if err != nil {
		// The action is already done. Hiding its result could make the program
		// repeat it. The next request is refused while the fault lasts.
		slog.Error("result not recorded", "error", err)
	}
	return to.send(text)
}

// store records an event. The content of one that is too long is replaced by
// its hash.
func (s *session) store(ctx context.Context, e event) (uint64, error) {
	e.Server, e.Session = s.server, s.id
	raw, err := encode(e)
	if err == nil && len(raw) > journal.MaxEvent {
		e.Params, e.Result, e.Error = summary(e.Params), summary(e.Result), summary(e.Error)
		raw, err = encode(e)
	}
	if err != nil {
		return 0, err
	}
	return s.record(ctx, raw)
}

func encode(e event) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	err := enc.Encode(e)
	return bytes.TrimSpace(out.Bytes()), err
}

// summary has the size and the hash of a body, as it was sent without spaces.
func summary(body json.RawMessage) json.RawMessage {
	if body == nil {
		return nil
	}
	text := compact(body)
	return fmt.Appendf(nil, `{"bytes":%d,"sha256":"%x"}`, len(text), sha256.Sum256([]byte(text)))
}

// otherWriting refuses names such as "Method". Some parsers do not look at the
// case, so the other side could read an action where this one sees none.
func otherWriting(fields map[string]json.RawMessage) error {
	for name := range fields {
		for _, known := range []string{"jsonrpc", "id", "method", "params", "result", "error"} {
			if name != known && strings.EqualFold(name, known) {
				return fmt.Errorf("the name %q can be taken for %q", name, known)
			}
		}
	}
	return nil
}

// identifier is the same text for every way to write an identifier.
func identifier(raw json.RawMessage) string {
	var text *string
	if json.Unmarshal(raw, &text) == nil && text != nil {
		raw, _ = json.Marshal(*text)
	}
	return compact(raw)
}

func compact(raw json.RawMessage) string {
	var text bytes.Buffer
	if json.Compact(&text, raw) != nil {
		return ""
	}
	return text.String()
}

// expect takes a place for the answer of a request.
func (s *side) expect(id string, quiet bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, repeated := s.waiting[id]; repeated || len(s.waiting) >= maxWaiting {
		return false
	}
	s.waiting[id] = request{quiet: quiet}
	return true
}

func (s *side) recorded(id string, index uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiting[id] = request{record: &index}
}

func (s *side) forget(id string) { s.answered(id) }

// answered returns the request that has its answer now.
func (s *side) answered(id string) request {
	s.mu.Lock()
	defer s.mu.Unlock()
	asked := s.waiting[id]
	delete(s.waiting, id)
	return asked
}

func refusal(id json.RawMessage, code int, reason string) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": reason}})
	if err != nil {
		panic(err) // Its own text and an identifier that was already read.
	}
	return raw
}
