// Package loglist reads the lists with which witnesses learn about new logs.
// The format is described in https://witness-network.org/log-list-format.
package loglist

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"kuo.run/witness/internal/installation"
)

const (
	header     = "logs/v0"
	maxOrigin  = 255
	maxContact = 500

	// What a list may hold. A longer one is refused as a whole, so that nobody
	// can fill the memory of the witness with it.
	maxEntries = 20000
	maxLine    = 4096
)

// Log is one entry of a list.
type Log struct {
	Key    string // Verifier key.
	Origin string // First line of its checkpoints. The name of the key by default.
	// PerDay is how many submissions the log may make in a day.
	PerDay  int
	Contact string
}

// String returns the entry in the format of a list.
func (l Log) String() string {
	origin := ""
	if name, _, _ := strings.Cut(l.Key, "+"); name != l.Origin {
		origin = "origin " + l.Origin + "\n"
	}
	return fmt.Sprintf("vkey %s\n%sqpd %d\ncontact %s\n", l.Key, origin, l.PerDay, l.Contact)
}

func (l Log) check() error {
	if _, err := installation.LogVerifier(l.Key); err != nil {
		return err
	}
	if l.Origin == "" || len(l.Origin) > maxOrigin || !utf8.ValidString(l.Origin) || strings.ContainsFunc(l.Origin, unicode.IsControl) {
		return errors.New("invalid origin")
	}
	return nil
}

// Parse reads a complete list. A list with another structure is an error. An
// entry whose key or origin cannot be used is skipped and counted, so that a
// key type that this version does not know never holds back the other logs.
func Parse(data []byte) (logs []Log, skipped int, err error) {
	r := &reader{rest: data}
	if r.advance(); string(r.line) != header {
		return nil, 0, errors.New("not a list of logs")
	}
	r.advance()
	for r.line != nil {
		if len(logs)+skipped == maxEntries {
			return nil, 0, errors.New("too many logs in the list")
		}
		l, err := r.entry()
		if err != nil {
			return nil, 0, err
		}
		if l.check() != nil {
			skipped++
			continue
		}
		logs = append(logs, l)
	}
	if r.long {
		return nil, 0, errors.New("a line of the list is too long")
	}
	return logs, skipped, nil
}

// reader goes through a list line by line and keeps nothing of it.
type reader struct {
	rest []byte
	line []byte // Current one, or nil at the end.
	long bool   // The end is a line that is too long.
}

// advance goes to the next line that is not empty or a comment.
func (r *reader) advance() {
	for len(r.rest) > 0 {
		line, rest, _ := bytes.Cut(r.rest, []byte("\n"))
		if len(line) > maxLine {
			r.rest, r.line, r.long = nil, nil, true
			return
		}
		r.rest = rest
		if line = bytes.TrimSpace(line); len(line) > 0 && line[0] != '#' {
			r.line = line
			return
		}
	}
	r.line = nil
}

// ParseLog reads a single entry without the header of a list.
func ParseLog(data []byte) (Log, error) {
	logs, _, err := Parse(append([]byte(header+"\n"), data...))
	if err != nil {
		return Log{}, err
	}
	if len(logs) != 1 {
		return Log{}, errors.New("expected one log")
	}
	return logs[0], nil
}

// field takes the current line if it has a name.
func (r *reader) field(name string) (string, bool) {
	key, value, _ := bytes.Cut(r.line, []byte(" "))
	if r.line == nil || string(key) != name {
		return "", false
	}
	text := string(bytes.TrimSpace(value))
	r.advance()
	return text, true
}

// entry takes the lines of one log, which always have the same order.
func (r *reader) entry() (Log, error) {
	var l Log
	var ok bool
	if l.Key, ok = r.field("vkey"); !ok {
		return l, errors.New("expected vkey line")
	}
	if l.Origin, ok = r.field("origin"); !ok {
		l.Origin, _, _ = strings.Cut(l.Key, "+")
	}
	perDay, ok := r.field("qpd")
	n, err := strconv.ParseInt(perDay, 10, 32)
	if !ok || err != nil || n < 1 || strconv.FormatInt(n, 10) != perDay {
		return l, errors.New("expected qpd line")
	}
	l.PerDay = int(n)
	if l.Contact, ok = r.field("contact"); !ok {
		return l, errors.New("expected contact line")
	}
	if len(l.Contact) > maxContact {
		l.Contact = strings.ToValidUTF8(l.Contact[:maxContact], "")
	}
	return l, nil
}
