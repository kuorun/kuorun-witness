package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/mod/sumdb/note"

	"kuo.run/witness/internal/custody"
	"kuo.run/witness/internal/doctor"
	"kuo.run/witness/internal/gateway"
	"kuo.run/witness/internal/heartbeat"
	"kuo.run/witness/internal/installation"
	"kuo.run/witness/internal/limits"
	"kuo.run/witness/internal/observer"
	"kuo.run/witness/internal/policy"
	"kuo.run/witness/internal/pulse"
	"kuo.run/witness/internal/server"
	"kuo.run/witness/internal/version"
	"kuo.run/witness/internal/witness"
)

func commands() []group {
	return []group{
		{"Installation", []command{
			{"init", "ROOT NAME LOG_KEY", "Create a witness with a local Ed25519 key", initLocal},
			{"init-hybrid", "ROOT NAME LOG_KEY", "Create a witness with local Ed25519 and ML-DSA-44 keys", initHybrid},
			{"init-kms", "ROOT NAME LOG_KEY PINS", "Create a witness that signs with two AWS KMS keys", initKMS},
			{"rejoin-kms", "ROOT NAME LOG_KEY PINS", "Continue a KMS witness on a new host with its two original volumes", rejoinKMS},
			{"public", "ROOT", "Print the raw Ed25519 public key", printPublic},
			{"prove", "ROOT CHALLENGE", "Answer an enrolment challenge with the Ed25519 key", prove},
			{"prove-hybrid", "ROOT CHALLENGE", "Answer an enrolment challenge with both keys", proveHybrid},
			{"allocate", "RESERVATIONS DIR [PREVIOUS]", "Create the client tokens and the limits file of a witness", allocate},
			{"check", "ROOT", "Compare the client limits with the installation", checkLimits},
			{"doctor", "ROOT", "Review an installation before it goes into service", runDoctor},
		}},
		{"Service", []command{
			{"serve", "ROOT", "Run the witness", serve},
			{"serve-recovered", "ROOT CHECKPOINT", "Run it only if the state matches an independent checkpoint", serveRecovered},
			{"gateway", "PRIVATE_IP:PORT TLS_DIR", "Forward submissions to a witness over mutual TLS", serveGateway},
			{"drain", "ROOT", "Stop admitting work, also after a restart", drain},
			{"resume", "ROOT", "Admit work again", resume},
			{"accept-clock", "ROOT", "Accept a clock behind the current checkpoint", acceptClock},
			{"renew-counter", "ROOT", "Create the outside counter again after it was lost", renewCounter},
			{"logs", "ROOT", "Print every log that the witness follows and its last tree", listLogs},
			{"unfollow", "ROOT ORIGIN", "Stop following a log from a list", unfollow},
			{"follow", "ROOT ORIGIN", "Continue with a log after unfollow", follow},
			{"probe", "livez|readyz", "Query the health of the local service", probe},
			{"pulse", "TOKEN_FILE", "Report the status of the witness to the console", sendPulse},
			{"sync", "TOKEN_FILE DIR", "Apply the reservations of the console to the client limits", syncLimits},
		}},
		{"Verification", []command{
			{"verify", "POLICY NOTE", "Check the cosignatures that a client requires", verify},
			{"observe-init", "POLICY DIR NOTE", "Start an independent chain of observations", observeInit},
			{"observe", "POLICY DIR NOTE PROOF", "Add a checkpoint with its consistency proof", observe},
			{"audit-observations", "POLICY DIR HEAD_ID", "Verify the chain up to an external reference", auditObservations},
			{"export-observation", "POLICY DIR", "Print the last observed checkpoint", exportObservation},
			{"archive-s3", "POLICY DIR BUCKET OWNER", "Copy the last observation to immutable storage", archiveS3},
		}},
		{"Heartbeat", []command{
			{"heartbeat-key", "LOG", "Print the verifier key of a heartbeat log", heartbeatKey},
			{"heartbeat", "LOG WITNESSES", "Submit one checkpoint a minute to each witness of a list", runHeartbeat},
		}},
		{"Samples and version", []command{
			{"log", "", "Create the key of a sample log in the current directory", sampleLog},
			{"fixture", "", "Print two submissions of the sample log", sampleSubmissions},
			{"version", "", "Print the version", printVersion},
		}},
	}
}

func printLine(env environment, text string, err error) error {
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(env.out, text)
	return err
}

func initLocal(env environment, args []string) error {
	key, err := custody.Create(env.Deployment, args[0], args[1], args[2])
	return printLine(env, key, err)
}

func initHybrid(env environment, args []string) error {
	keys, err := custody.CreateHybrid(env.Deployment, args[0], args[1], args[2])
	return printLine(env, keys, err)
}

func initKMS(env environment, args []string) error {
	pins, err := os.ReadFile(args[3])
	if err != nil {
		return err
	}
	keys, err := custody.CreateKMS(env.Deployment, args[0], args[1], args[2], pins, nil)
	return printLine(env, keys, err)
}

func rejoinKMS(env environment, args []string) error {
	pins, err := os.ReadFile(args[3])
	if err != nil {
		return err
	}
	keys, err := witness.RejoinKMS(env.Deployment, args[0], args[1], args[2], pins, nil)
	return printLine(env, keys, err)
}

func printPublic(env environment, args []string) error {
	key, err := os.ReadFile(filepath.Join(args[0], installation.Public))
	if err != nil {
		return err
	}
	if _, err := note.NewVerifier(string(key)); err != nil {
		return err
	}
	raw, err := installation.KeyBytes(string(key))
	return printLine(env, base64.StdEncoding.EncodeToString(raw), err)
}

func prove(env environment, args []string) error {
	if err := witness.Match(env.Deployment, args[0]); err != nil {
		return err
	}
	proof, err := custody.Prove(env.Deployment, args[0], args[1])
	return printLine(env, proof, err)
}

func proveHybrid(env environment, args []string) error {
	if err := witness.Match(env.Deployment, args[0]); err != nil {
		return err
	}
	proof, err := custody.ProveHybrid(env.Deployment, args[0], args[1], nil)
	return printLine(env, proof, err)
}

func allocate(env environment, args []string) error {
	export, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	previous := ""
	if len(args) == 3 {
		previous = args[2]
	}
	r, err := limits.Allocate(env.Deployment, export, args[1], previous)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.out, "%s: %d of %d reservations\n", r.Node, len(r.Allocations), r.Policy.Slots)
	for _, a := range r.Allocations {
		state := "new token"
		if a.Kept {
			state = "same token"
		}
		fmt.Fprintf(env.out, "%s  %d RPM  %s  %q\n", a.ID, a.RPM, state, a.Client)
	}
	if len(r.Allocations) == 0 {
		fmt.Fprintln(env.out, "No clients. The calibration token admits one submission a minute, only for the operator.")
	}
	return nil
}

func checkLimits(env environment, args []string) error {
	if err := witness.Match(env.Deployment, args[0]); err != nil {
		return err
	}
	quota, err := limits.Load(env.Config)
	if err != nil {
		return err
	}
	file := quota.File()
	if file == nil {
		return errors.New("set KUO_CLIENTS to a v2 limits file")
	}
	if err := quota.MatchInstallation(args[0]); err != nil {
		return err
	}
	fmt.Fprintf(env.out, "Managed gateway host: %s\n", file.Hostname())
	fmt.Fprintf(env.out, "Configuration OK: %s, %s, %d RPM, %d reservations\n", env.Stage, file.Policy.Checksum, file.Policy.RPM, len(file.Clients))
	return nil
}

func runDoctor(env environment, args []string) error {
	if !doctor.Run(env.out, env.Config, args[0]) {
		return errReported
	}
	return nil
}

func serve(env environment, args []string) error { return serveWitness(env, "serve", args[0], "") }

func serveRecovered(env environment, args []string) error {
	if args[1] == "" {
		return errors.New("missing recovery checkpoint")
	}
	return serveWitness(env, "serve-recovered", args[0], args[1])
}

func serveWitness(env environment, mode, root, recovery string) error {
	if err := env.CheckListener(); err != nil {
		return err
	}
	server.StructuredLogs()
	w, err := witness.Open(witness.Options{Config: env.Config, Root: root, Recovery: recovery})
	if err != nil {
		return err
	}
	defer func() {
		if err := w.Close(); err != nil {
			slog.Error("writer lock kept until the process ends", "error", err)
		}
	}()
	options := server.Options{Config: env.Config, Mode: mode, Changed: w.Changed, Stalled: w.Stalled, Background: w.Run}
	if link := w.Link(); link != nil {
		options.TLS = link.ServerConfig()
	}
	if env.TLS != "" {
		options.Public = w.Public()
	}
	if env.Encrypted() || env.Monitor {
		options.Monitor = w.Monitor(env.Monitor)
	}
	return server.Run(w, options)
}

func serveGateway(env environment, args []string) error {
	if err := env.CheckListener(); err != nil {
		return err
	}
	if env.Encrypted() {
		return errors.New("the gateway listens behind a local TLS proxy, without KUO_TLS or KUO_MTLS")
	}
	server.StructuredLogs()
	g, err := gateway.Open(env.Config, args[0], args[1])
	if err != nil {
		return err
	}
	return server.Run(g, server.Options{Config: env.Config, Mode: "gateway", Changed: g.Changed})
}

func heartbeatKey(env environment, args []string) error {
	key, err := heartbeat.VerifierKey(env.Deployment, args[0])
	return printLine(env, key, err)
}

func runHeartbeat(env environment, args []string) error {
	server.StructuredLogs()
	h, err := heartbeat.Open(env.Deployment, args[0], args[1], nil)
	if err != nil {
		return err
	}
	if env.PublicTargets {
		h.OnlyPublic()
	}
	// It only serves its own probes and metrics.
	env.Listen = env.MonitorAddress()
	return server.Run(h, server.Options{Config: env.Config, Mode: "heartbeat", Stalled: h.Stalled, Background: h.Run})
}

func drain(env environment, args []string) error {
	return printLine(env, "drain accepted", witness.Drain(args[0]))
}

func resume(env environment, args []string) error {
	return printLine(env, "resume accepted", witness.Resume(env.Deployment, args[0]))
}

func acceptClock(env environment, args []string) error {
	return printLine(env, "clock accepted for the current checkpoint", witness.AcceptClock(env.Deployment, args[0]))
}

func renewCounter(env environment, args []string) error {
	return printLine(env, "outside counter renewed", witness.RenewCounter(env.Config, args[0], nil))
}

func listLogs(env environment, args []string) error {
	main, err := witness.Examine(env.Deployment, args[0])
	if err != nil {
		return err
	}
	followed, err := witness.ExamineFollowed(env.Deployment, args[0])
	if err != nil {
		return err
	}
	for _, log := range append([]witness.Status{main}, followed...) {
		state := "no checkpoint yet"
		switch {
		case log.Err != nil:
			state = "closed: " + log.Err.Error()
		case log.Ended:
			state = "no longer followed"
		case !log.Signed.IsZero():
			state = fmt.Sprintf("size %d, signed %s", log.Size, log.Signed.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(env.out, "%q  %s\n", log.Origin, state)
	}
	return nil
}

func unfollow(env environment, args []string) error {
	return printLine(env, "log no longer followed", witness.Unfollow(env.Deployment, args[0], args[1]))
}

func follow(env environment, args []string) error {
	return printLine(env, "log followed again", witness.Follow(env.Deployment, args[0], args[1]))
}

func probe(env environment, args []string) error {
	if args[0] != "livez" && args[0] != "readyz" {
		return errors.New("usage: kuorun probe livez|readyz")
	}
	return server.Probe(env.Config, args[0])
}

func sendPulse(env environment, args []string) error {
	console, err := pulse.Console(env.Stage, os.Getenv("KUO_PORTAL"))
	if err != nil {
		return err
	}
	return pulse.Send(context.Background(), env.Config, console, args[0])
}

func syncLimits(env environment, args []string) error {
	console, err := pulse.Console(env.Stage, os.Getenv("KUO_PORTAL"))
	if err != nil {
		return err
	}
	if path := limits.Path(args[1]); filepath.Clean(env.Clients) != path {
		return errors.New("set KUO_CLIENTS to " + path)
	}
	export, err := pulse.Reservations(context.Background(), console, args[0])
	if err != nil || export == nil {
		return err
	}
	changed, err := limits.Sync(env.Deployment, export, args[1])
	if err == nil && changed {
		fmt.Fprintln(env.out, "limits renewed")
	}
	return err
}

func verify(env environment, args []string) error {
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	p, err := policy.Parse(raw)
	if err != nil {
		return err
	}
	checkpoint, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	return printLine(env, "quorum verified", p.Verify(env.Deployment, checkpoint))
}

func openObserver(env environment, args []string) (*observer.Observer, error) {
	raw, err := observer.ReadLimited(args[0], 1<<20)
	if err != nil {
		return nil, err
	}
	return observer.New(env.Deployment, raw, args[1])
}

func observeInit(env environment, args []string) error {
	o, err := openObserver(env, args)
	if err != nil {
		return err
	}
	checkpoint, err := observer.ReadLimited(args[2], 1<<20)
	if err != nil {
		return err
	}
	id, err := o.Start(checkpoint)
	return printLine(env, id, err)
}

func observe(env environment, args []string) error {
	o, err := openObserver(env, args)
	if err != nil {
		return err
	}
	checkpoint, err := observer.ReadLimited(args[2], 1<<20)
	if err != nil {
		return err
	}
	raw, err := observer.ReadLimited(args[3], 8192)
	var hashes [][]byte
	if err != nil || json.Unmarshal(raw, &hashes) != nil || hashes == nil {
		return errors.New("expected JSON array of consistency hashes")
	}
	id, err := o.Observe(checkpoint, hashes)
	return printLine(env, id, err)
}

func auditObservations(env environment, args []string) error {
	o, err := openObserver(env, args)
	if err != nil {
		return err
	}
	count, err := o.Audit(args[2])
	return printLine(env, fmt.Sprintf("%d observations verified", count), err)
}

func exportObservation(env environment, args []string) error {
	o, err := openObserver(env, args)
	if err != nil {
		return err
	}
	record, _, err := o.Head()
	if err != nil {
		return err
	}
	_, err = env.out.Write(record.Note)
	return err
}

func archiveS3(env environment, args []string) error {
	o, err := openObserver(env, args)
	if err != nil {
		return err
	}
	key, version, err := o.Archive(nil, args[2], args[3])
	return printLine(env, key+" "+version, err)
}

func printVersion(env environment, _ []string) error { return printLine(env, version.String(), nil) }
