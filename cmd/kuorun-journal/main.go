// Command kuorun-journal keeps a private log of what a program does, with
// checkpoints that independent witnesses cosign.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"kuo.run/witness/internal/config"
	"kuo.run/witness/internal/journal"
	"kuo.run/witness/internal/mcp"
	"kuo.run/witness/internal/server"
	"kuo.run/witness/internal/version"
)

const usage = `Kuorun journal keeps a private log of what a program does, and has its
checkpoints cosigned by independent witnesses.

usage: kuorun-journal COMMAND [ARGUMENTS]

Journal
  init DIR LOG              Create a journal and print the verifier key of its log
  key DIR                   Print the verifier key again
  serve DIR                 Store records and submit their checkpoints
  forget DIR DATE           Remove the content of the days before a date

Records
  add                       Store the JSON object of the standard input
  mcp NAME COMMAND [ARG...] Run an MCP server and record what is asked of it

Verification
  prove DIR NUMBER          Print the proof of a record
  verify POLICY PROOF       Check a proof with your own policy
  check DIR [CHECKPOINT]    Read every record and look for changes

  version                   Print the version

See docs/journal.md for the files and the environment.
`

// notStored is the exit status when an action has no record. Programs that ask
// before each action take it as a refusal.
const notStored = 2

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout)
	if err == nil {
		return
	}
	var ended *exec.ExitError
	if errors.As(err, &ended) {
		os.Exit(max(1, ended.ExitCode()))
	}
	fmt.Fprintln(os.Stderr, "kuorun-journal:", err)
	if errors.Is(err, errNotStored) {
		os.Exit(notStored)
	}
	os.Exit(1)
}

var errNotStored = errors.New("not recorded")

func run(args []string, in io.Reader, out io.Writer) error {
	name := ""
	if len(args) > 0 {
		name, args = args[0], args[1:]
	}
	expect := func(least, most int) error {
		if len(args) < least || len(args) > most {
			return fmt.Errorf("wrong number of arguments for %s, run kuorun-journal help", name)
		}
		return nil
	}
	switch name {
	case "help", "-h", "-help", "--help":
		_, err := io.WriteString(out, usage)
		return err
	case "init":
		if err := expect(2, 2); err != nil {
			return err
		}
		return create(args[0], args[1], out)
	case "key":
		if err := expect(1, 1); err != nil {
			return err
		}
		key, err := journal.VerifierKey(args[0])
		return printLine(out, key, err)
	case "serve":
		if err := expect(1, 1); err != nil {
			return err
		}
		return serve(args[0])
	case "forget":
		if err := expect(2, 2); err != nil {
			return err
		}
		days, err := journal.Forget(args[0], args[1])
		return printLine(out, fmt.Sprintf("%d days removed", days), err)
	case "add":
		if err := expect(0, 0); err != nil {
			return err
		}
		return add(in, out)
	case "mcp":
		if len(args) < 2 {
			return expect(2, 2)
		}
		return record(args[0], args[1:], in, out)
	case "prove":
		if err := expect(2, 2); err != nil {
			return err
		}
		return prove(args[0], args[1], out)
	case "verify":
		if err := expect(2, 2); err != nil {
			return err
		}
		return verify(args[0], args[1], out)
	case "check":
		if err := expect(1, 2); err != nil {
			return err
		}
		return check(args, out)
	case "version":
		return printLine(out, version.String(), nil)
	}
	return fmt.Errorf("unknown command %q, run kuorun-journal help", name)
}

func printLine(out io.Writer, text string, err error) error {
	if err == nil {
		_, err = fmt.Fprintln(out, text)
	}
	return err
}

func create(dir, log string, out io.Writer) error {
	d, err := config.NewDeployment(os.Getenv("KUO_STAGE"), log)
	if err != nil {
		return err
	}
	key, err := journal.Create(dir, d)
	return printLine(out, key, err)
}

// address is where the journal of this host listens.
func address() string {
	if a := os.Getenv("KUO_JOURNAL_LISTEN"); a != "" {
		return a
	}
	return journal.DefaultListen
}

func serve(dir string) error {
	if err := journal.Local(address()); err != nil {
		return err
	}
	server.StructuredLogs()
	j, err := journal.Open(dir)
	if err != nil {
		return err
	}
	defer j.Close()
	return server.Run(service{j.Handler(), j}, server.Options{
		Config: config.Config{Deployment: config.Deployment{Stage: j.Stage, Log: j.Log}, Listen: address()},
		Mode:   "journal", Stalled: j.Stalled, Background: j.Run,
	})
}

func connect() (*journal.Client, error) {
	return journal.Connect(address(), os.Getenv("KUO_JOURNAL_TOKEN"))
}

func add(in io.Reader, out io.Writer) error {
	event, err := io.ReadAll(io.LimitReader(in, journal.MaxEvent+1))
	if err != nil {
		return fmt.Errorf("%w: %w", errNotStored, err)
	}
	c, err := connect()
	if err != nil {
		return fmt.Errorf("%w: %w", errNotStored, err)
	}
	receipt, err := c.Add(context.Background(), event)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotStored, err)
	}
	return json.NewEncoder(out).Encode(receipt)
}

func record(name string, command []string, in io.Reader, out io.Writer) error {
	server.StructuredLogs()
	c, err := connect()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return mcp.Run(ctx, func(ctx context.Context, event []byte) (uint64, error) {
		receipt, err := c.Add(ctx, event)
		return receipt.Index, err
	}, name, command, in, out, os.Stderr)
}

func prove(dir, number string, out io.Writer) error {
	index, err := strconv.ParseUint(number, 10, 63)
	if err != nil {
		return errors.New("expected the number of a record")
	}
	proof, err := journal.Prove(dir, index)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, proof.String())
	return err
}

func verify(policyPath, proofPath string, out io.Writer) error {
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return err
	}
	trust, err := journal.ParsePolicy(raw)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(proofPath)
	if err != nil {
		return err
	}
	proof, err := journal.ParseProof(text)
	if err != nil {
		return err
	}
	v, err := proof.Verify(trust, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Record %d of %s\nWritten at   %s, by the journal\nWitnessed at %s, by the policy\n\n%s\n",
		v.Index, v.Log, v.Written, v.Witnessed.Format(time.RFC3339), journal.Visible(v.Event))
	return nil
}

func check(args []string, out io.Writer) error {
	var external []byte
	if len(args) == 2 {
		var err error
		if external, err = os.ReadFile(filepath.Clean(args[1])); err != nil {
			return err
		}
	}
	report, err := journal.Check(args[0], external)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d of %d signed records are here as they were signed\n", report.Intact, report.Signed)
	for _, place := range report.Damaged {
		fmt.Fprintln(out, place)
	}
	if len(report.Damaged) > 0 {
		return errors.New("the journal is damaged")
	}
	return nil
}
