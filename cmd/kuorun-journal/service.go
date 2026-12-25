package main

import (
	"net/http"

	"kuo.run/witness/internal/journal"
)

// service is a journal behind its handler.
type service struct {
	http.Handler
	journal *journal.Journal
}

func (s service) Reload() error { return s.journal.Reload() }
