// Package config reads the settings of one witness from its environment.
package config

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const (
	// Staging and Production never share keys, state or client limits.
	Staging    = "staging"
	Production = "production"

	// SampleLog is the log used by the quick start. Production refuses it.
	SampleLog = "staging.kuo.run/log"

	// NoCounter is the decision of an operator to stop using an outside counter.
	NoCounter = "none"

	defaultAddress = "127.0.0.1:8080"
	defaultMonitor = "127.0.0.1:8081"
)

// Deployment is the scope of an installation. Every marker, key file and
// limits file is bound to one stage and to one log.
type Deployment struct {
	Stage string
	// Log is the origin line of the log's checkpoints.
	Log string
}

// Config holds the environment. Numeric limits stay as text, so that only the
// commands that apply them reject an invalid value.
type Config struct {
	Deployment
	Listen   string // LISTEN
	TLS      string // KUO_TLS, directory with the certificate of a public listener
	MTLS     string // KUO_MTLS, directory with the certificates of a private one
	Clients  string // KUO_CLIENTS, limits file
	RPM      string // KUO_RPM
	Inflight string // KUO_MAX_INFLIGHT
	// PerAddress bounds the connections of each address, for a listener that has
	// no balancer in front. KUO_MAX_PER_ADDRESS
	PerAddress string
	Monitor    bool // KUO_MONITOR

	// MonitorListen serves probes and metrics when the main listener is not a
	// local plain HTTP endpoint, or when the operator asks for a monitor. Each
	// witness of a host needs its own. KUO_MONITOR_LISTEN
	MonitorListen string

	LogLists   string // KUO_LOG_LISTS, addresses and files with more logs
	ListedOnly bool   // KUO_LISTED_ONLY, pause the logs that leave the lists
	PublicRPM  string // KUO_PUBLIC_RPM
	PublicMain bool   // KUO_PUBLIC_MAIN, the main log needs no client token
	Reads      bool   // KUO_READS

	PublicTargets bool // KUO_PUBLIC_TARGETS, the heartbeat only connects to public addresses

	// Counter is where the number that shows whether the volumes are the last
	// ones is kept outside the host. NoCounter stops using it. KUO_COUNTER
	Counter string
}

var origin = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,199}$`)

// NewDeployment validates a stage and a log origin. An empty stage means
// staging, and staging without an origin uses the sample log.
func NewDeployment(stage, log string) (Deployment, error) {
	if stage == "" {
		stage = Staging
	}
	if stage != Staging && stage != Production {
		return Deployment{}, errors.New("KUO_STAGE must be staging or production")
	}
	if log == "" && stage == Staging {
		log = SampleLog
	}
	if !origin.MatchString(log) || strings.Contains(log, "://") || strings.Contains(log, "..") {
		return Deployment{}, errors.New("set KUO_LOG_ORIGIN to a C2SP log name")
	}
	if stage == Production && log == SampleLog {
		return Deployment{}, errors.New("reserved staging origin")
	}
	return Deployment{stage, log}, nil
}

// FromEnv reads the process environment.
func FromEnv() (Config, error) {
	deployment, err := NewDeployment(os.Getenv("KUO_STAGE"), os.Getenv("KUO_LOG_ORIGIN"))
	if err != nil {
		return Config{}, err
	}
	c := Config{
		Deployment: deployment,
		Listen:     os.Getenv("LISTEN"),
		TLS:        os.Getenv("KUO_TLS"),
		MTLS:       os.Getenv("KUO_MTLS"),
		Clients:    os.Getenv("KUO_CLIENTS"),
		RPM:        os.Getenv("KUO_RPM"),
		Inflight:   os.Getenv("KUO_MAX_INFLIGHT"),
		PerAddress: os.Getenv("KUO_MAX_PER_ADDRESS"),
		Monitor:    os.Getenv("KUO_MONITOR") == "1",
		LogLists:   strings.TrimSpace(os.Getenv("KUO_LOG_LISTS")),
		ListedOnly: os.Getenv("KUO_LISTED_ONLY") == "1",
		PublicRPM:  os.Getenv("KUO_PUBLIC_RPM"),
		PublicMain: os.Getenv("KUO_PUBLIC_MAIN") == "1",
		Reads:      os.Getenv("KUO_READS") == "1",

		MonitorListen: os.Getenv("KUO_MONITOR_LISTEN"),
		PublicTargets: os.Getenv("KUO_PUBLIC_TARGETS") == "1",
		Counter:       strings.TrimSpace(os.Getenv("KUO_COUNTER")),
	}
	if c.Listen == "" {
		c.Listen = defaultAddress
	}
	if c.TLS != "" && c.MTLS != "" {
		return Config{}, errors.New("set KUO_TLS or KUO_MTLS, not both")
	}
	if c.MonitorListen != "" {
		if addr, err := netip.ParseAddrPort(c.MonitorListen); err != nil || addr.Port() == 0 || !addr.Addr().IsLoopback() {
			return Config{}, errors.New("KUO_MONITOR_LISTEN must be a loopback IP:port")
		}
	}
	return c, nil
}

// CheckListener applies the rules of a production endpoint. It must say whose
// submissions it admits, and have a certificate unless it only listens on the
// local host.
func (c Config) CheckListener() error {
	if c.Stage != Production {
		return nil
	}
	if c.Clients == "" && c.LogLists == "" && !c.PublicMain {
		return errors.New("production requires KUO_CLIENTS, KUO_LOG_LISTS or KUO_PUBLIC_MAIN")
	}
	addr, err := netip.ParseAddrPort(c.Listen)
	if err != nil || addr.Port() == 0 {
		return errors.New("expected IP:port")
	}
	if !addr.Addr().IsLoopback() && !c.Encrypted() {
		return errors.New("production remote listeners require KUO_TLS or KUO_MTLS")
	}
	return nil
}

// Encrypted reports whether the main listener has a certificate. The local
// probes and metrics then have an address of their own.
func (c Config) Encrypted() bool { return c.TLS != "" || c.MTLS != "" }

// MonitorAddress is where the local probes and metrics are served.
func (c Config) MonitorAddress() string {
	if c.MonitorListen == "" {
		return defaultMonitor
	}
	return c.MonitorListen
}

// LocalURL is the address of the probes and metrics seen from this host.
func (c Config) LocalURL() (string, error) {
	addr := c.Listen
	if c.Encrypted() || c.Monitor {
		addr = c.MonitorAddress()
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	// It never leaves this computer.
	return (&url.URL{Scheme: "http", Host: net.JoinHostPort(host, port)}).String(), nil
}
