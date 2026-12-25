package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"kuo.run/witness/internal/config"
)

// notify reports to systemd when the unit has Type=notify.
func notify(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(state))
}

// watchdog only covers a process that no longer advances. A storage or custody
// fault keeps it alive, because a restart would not solve either.
func watchdog(ctx context.Context, stalled func() bool) {
	usec, err := strconv.Atoi(os.Getenv("WATCHDOG_USEC"))
	if err != nil || usec < 2_000_000 {
		return
	}
	tick := time.NewTicker(time.Duration(usec) * time.Microsecond / 3)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if stalled == nil || !stalled() {
				notify("WATCHDOG=1")
			}
		}
	}
}

// Probe is the health check of a container without a shell or an HTTP client.
// The path is livez or readyz.
func Probe(cfg config.Config, path string) error {
	base, err := cfg.LocalURL()
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 3 * time.Second}
	reply, err := client.Get(base + "/" + path)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent {
		return errors.New(path + ": " + reply.Status)
	}
	return nil
}
