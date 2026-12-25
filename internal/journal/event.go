package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// MaxEvent is what one record can hold.
	MaxEvent = 256 << 10
	maxDepth = 100
	omitted  = "[omitted]"
)

// Strict checks that a text is one JSON object that every parser reads in the
// same way. A repeated name, for example, would let a program see one action
// and the journal another.
func Strict(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("the text is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil {
		return err
	}
	if first != json.Delim('{') {
		return errors.New("expected one JSON object")
	}
	if err := object(dec, 1); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the object")
	}
	return nil
}

func object(dec *json.Decoder, depth int) error {
	names := map[string]bool{}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return err
		}
		if names[name.(string)] {
			return fmt.Errorf("the name %q is repeated", name)
		}
		names[name.(string)] = true
		if err := value(dec, depth); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func value(dec *json.Decoder, depth int) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if depth == maxDepth {
		return errors.New("too many levels")
	}
	switch token {
	case json.Delim('{'):
		return object(dec, depth+1)
	case json.Delim('['):
		for dec.More() {
			if err := value(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

// commonSecrets are the names that a new journal omits.
var commonSecrets = []string{
	"password", "passwd", "passphrase", "secret", "client_secret", "token", "access_token", "refresh_token", "id_token",
	"api_key", "authorization", "cookie", "private_key", "credentials",
}

// plain is a name without the differences in how programs write it.
func plain(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(name))
}

// prepare returns an event as it is stored, without the values of the omitted
// names. Everything else keeps its value, and numbers all their digits.
func prepare(raw []byte, omit map[string]bool) ([]byte, error) {
	if len(raw) > MaxEvent {
		return nil, fmt.Errorf("an event has at most %d bytes", MaxEvent)
	}
	if err := Strict(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var event map[string]any
	if err := dec.Decode(&event); err != nil {
		return nil, err
	}
	remove(event, omit)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func remove(v any, omit map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for name, inside := range v {
			if omit[plain(name)] && inside != nil {
				v[name] = omitted
			} else {
				remove(inside, omit)
			}
		}
	case []any:
		for _, inside := range v {
			remove(inside, omit)
		}
	}
}

func omission(names []string) map[string]bool {
	omit := map[string]bool{}
	for name := range slices.Values(names) {
		omit[plain(name)] = true
	}
	return omit
}
