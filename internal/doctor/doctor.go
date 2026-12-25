// Package doctor reviews an installation before it goes into service.
package doctor

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/durable"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/limits"
	"kuo.run/witness/internal/loglist"
	"kuo.run/witness/internal/transport"
	"kuo.run/witness/internal/witness"
)

const (
	slowWrite     = 100 * time.Millisecond
	minFreeBytes  = 64 << 20
	minFreeInodes = 128
	expiryNotice  = 30 * 24 * time.Hour
	minOpenFiles  = 1024
)

// report writes one line per finding.
type report struct {
	w      io.Writer
	failed bool
}

func (r *report) line(level, text string, args ...any) {
	fmt.Fprintf(r.w, "%-4s  %s\n", level, fmt.Sprintf(text, args...))
}
func (r *report) ok(text string, args ...any)   { r.line("OK", text, args...) }
func (r *report) warn(text string, args ...any) { r.line("WARN", text, args...) }
func (r *report) fail(text string, args ...any) { r.failed = true; r.line("FAIL", text, args...) }

func (r *report) check(err error, good, bad string) bool {
	if err != nil {
		r.fail("%s: %v", bad, err)
		return false
	}
	r.ok("%s", good)
	return true
}

// Run reviews the installation at root and reports whether it can go into
// service. It never signs a checkpoint, changes the state or prints private
// material. Each finding names what to correct.
func Run(w io.Writer, cfg config.Config, root string) bool {
	r := &report{w: w}
	if os.Geteuid() == 0 {
		r.warn("running as root, use a dedicated account")
	}
	if !r.volumes(root) {
		return false
	}
	r.state(cfg, root)
	r.logs(cfg, root)
	r.externalKeys(cfg, root)
	r.counter(cfg, root)
	r.service(cfg, root)
	return !r.failed
}

func (r *report) volumes(root string) bool {
	device := map[string]uint64{}
	for _, dir := range []string{"keys", "state", "guard"} {
		path := filepath.Join(root, dir)
		var info syscall.Stat_t
		if err := syscall.Stat(path, &info); err != nil {
			r.fail("%s cannot be read: %v", dir, err)
			continue
		}
		device[dir] = uint64(info.Dev)
		if info.Mode&0077 != 0 {
			r.fail("%s is open to other accounts, set its permissions to 0700", dir)
		} else {
			r.ok("%s is private", dir)
		}
		files, _ := filepath.Glob(filepath.Join(path, "*"))
		for _, file := range files {
			if st, err := os.Lstat(file); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0077 != 0 {
				r.fail("%s/%s is open to other accounts, set its permissions to 0600", dir, filepath.Base(file))
			}
		}
	}
	if len(device) < 3 {
		return false
	}
	if device["state"] == device["guard"] {
		r.warn("state and guard share a volume, a single restore could take both back in time")
	} else {
		r.ok("state and guard are on different volumes")
	}
	for _, dir := range []string{"state", "guard"} {
		r.space(dir, filepath.Join(root, dir))
	}
	return true
}

func (r *report) space(name, path string) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err == nil {
		if free := fs.Bavail * uint64(fs.Bsize); free < minFreeBytes || fs.Files > 0 && fs.Ffree < minFreeInodes {
			r.fail("%s is almost full, %d MiB free", name, free>>20)
		} else {
			r.ok("%s has %d MiB free", name, free>>20)
		}
	}
	slowest, err := writeTime(path)
	switch {
	case err != nil:
		r.fail("%s does not accept durable writes: %v", name, err)
	case slowest > slowWrite:
		r.warn("%s takes up to %s per durable write, which limits its capacity", name, slowest.Round(time.Millisecond))
	default:
		r.ok("%s completes a durable write in %s", name, slowest.Round(10*time.Microsecond))
	}
}

// writeTime measures the slowest of a few durable writes with the same steps
// as a real update.
func writeTime(dir string) (time.Duration, error) {
	path := filepath.Join(dir, ".doctor")
	defer os.Remove(path)
	var slowest time.Duration
	for range 8 {
		start := time.Now()
		if err := durable.Write(path, make([]byte, 4096)); err != nil {
			return 0, err
		}
		slowest = max(slowest, time.Since(start))
	}
	return slowest, nil
}

func (r *report) state(cfg config.Config, root string) {
	id, err := installation.ReadIdentity(cfg.Deployment, root)
	if !r.check(err, "installation belongs to "+cfg.Log, "installation") {
		return
	}
	r.check(custody.CheckLocal(root, id), "keys can be read", "keys")
	status, err := witness.Examine(cfg.Deployment, root)
	if r.check(err, "state and marker match", "continuity") {
		if status.Interrupted {
			r.ok("an interrupted update will be completed at start")
		}
		switch {
		case status.Signed.IsZero():
			r.ok("no checkpoint yet")
		case status.Behind > 0:
			r.fail("system clock is %d seconds behind the last cosignature", int(status.Behind.Seconds()))
		default:
			r.ok("size %d, signed %s with every key", status.Size, status.Signed.UTC().Format(time.RFC3339))
		}
	}
	if n := witness.ConflictFiles(root); n > 0 {
		r.warn("%d records of conflicting log histories in %s", n, installation.Conflicts)
	}
	if witness.Paused(root) {
		r.warn("maintenance is on, run resume when the work is finished")
	}
}

// logs reviews the logs learnt from lists and the lists themselves.
func (r *report) logs(cfg config.Config, root string) {
	logs, err := witness.ExamineFollowed(cfg.Deployment, root)
	if err != nil {
		r.fail("logs from lists cannot be read: %v", err)
		return
	}
	closed := 0
	for _, log := range logs {
		switch {
		case log.Err != nil:
			closed++
			r.fail("log %q: %v", log.Origin, log.Err)
		case log.Behind > 0 && !log.Ended:
			r.fail("system clock is %d seconds behind the last cosignature of %q", int(log.Behind.Seconds()), log.Origin)
		}
	}
	if len(logs) > closed {
		r.ok("state and marker match in %d more logs", len(logs)-closed)
	}
	sources, err := loglist.Sources(cfg.Stage, cfg.LogLists)
	if err != nil {
		r.fail("lists of logs: %v", err)
		return
	}
	for _, source := range sources {
		if err := source.Refresh(context.Background()); err != nil {
			r.fail("list %s cannot be read: %v", source.Name(), err)
			continue
		}
		r.ok("list %s has %d logs", source.Name(), len(source.Logs))
		if source.Skipped > 0 {
			r.warn("%d entries of %s cannot be used", source.Skipped, source.Name())
		}
	}
}

func (r *report) externalKeys(cfg config.Config, root string) {
	if _, err := os.Stat(filepath.Join(root, installation.KMSPins)); os.IsNotExist(err) {
		return
	}
	keys, err := custody.Open(cfg.Deployment, root, nil)
	if err == nil {
		err = keys.Check()
	}
	r.check(err, "external keys sign and match the pinned public keys", "external keys")
}

// counter compares the number kept outside the host with the one of the guard.
func (r *report) counter(cfg config.Config, root string) {
	n, err := witness.CheckCounter(cfg, root)
	if err != nil {
		r.fail("outside counter: %v", err)
		return
	}
	switch cfg.Counter {
	case "", config.NoCounter:
		r.warn("no outside counter, so nothing shows that both volumes were restored together. Set KUO_COUNTER")
		return
	}
	if filepath.IsAbs(cfg.Counter) {
		var guard, outside syscall.Stat_t
		if syscall.Stat(filepath.Join(root, "guard"), &guard) == nil && syscall.Stat(cfg.Counter, &outside) == nil && guard.Dev == outside.Dev {
			r.warn("the outside counter is on the volume of guard, so both go back together")
		}
	}
	if n == 0 {
		r.ok("the outside counter can be read and starts with the witness")
	} else {
		r.ok("the outside counter matches the guard, at %d", n)
	}
}

func (r *report) service(cfg config.Config, root string) {
	if cfg.Clients == "" {
		r.warn("no client limits, set KUO_CLIENTS before accepting reservations")
	} else {
		quota, err := limits.Load(cfg)
		if err == nil {
			err = quota.MatchInstallation(root)
		}
		r.check(err, "client limits match this witness", "client limits")
	}
	switch {
	case cfg.TLS != "":
		link, err := transport.OpenPublic(cfg.TLS)
		r.certificate("public certificate", link, err)
	case cfg.MTLS != "":
		link, err := transport.Open(cfg.MTLS)
		r.certificate("transport certificate", link, err)
	}
	r.check(cfg.CheckListener(), "listener "+cfg.Listen+" is allowed in "+cfg.Stage, "listener")
	var files syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &files) == nil && files.Cur < minOpenFiles {
		r.warn("only %d open files allowed, set at least %d", files.Cur, minOpenFiles)
	}
}

func (r *report) certificate(name string, link *transport.Link, err error) {
	if !r.check(err, name+" can be read", name) {
		return
	}
	if left := time.Until(link.Expiry()); left < 0 {
		r.fail("%s has expired", name)
	} else if left < expiryNotice {
		r.warn("%s expires in %d days", name, int(left.Hours()/24))
	}
}
