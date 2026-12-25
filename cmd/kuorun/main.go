// Command kuorun runs an independent witness for transparency logs.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"kuo.run/witness/internal/config"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, errReported) {
			fmt.Fprintln(os.Stderr, "kuorun:", err)
		}
		os.Exit(1)
	}
}

// errReported is returned by commands that have already explained the failure.
var errReported = errors.New("failed")

// environment is what a command receives.
type environment struct {
	config.Config
	out io.Writer
}

type command struct {
	name    string
	args    string // Positional arguments. Those in brackets are optional.
	summary string
	run     func(env environment, args []string) error
}

type group struct {
	title    string
	commands []command
}

func (c command) usage() string { return strings.TrimSpace(c.name + " " + c.args) }

// arity returns how many arguments the command needs and how many it accepts.
func (c command) arity() (least, most int) {
	fields := strings.Fields(c.args)
	for _, field := range fields {
		if !strings.HasPrefix(field, "[") {
			least++
		}
	}
	return least, len(fields)
}

func find(name string) (command, bool) {
	for _, group := range commands() {
		for _, c := range group.commands {
			if c.name == name {
				return c, true
			}
		}
	}
	return command{}, false
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return errReported
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		return help(args[1:], stdout)
	}
	c, ok := find(args[0])
	if !ok {
		return fmt.Errorf("unknown command %q, run kuorun help", args[0])
	}
	if len(args) == 2 && (args[1] == "-h" || args[1] == "-help" || args[1] == "--help") {
		return help(args[:1], stdout)
	}
	if least, most := c.arity(); len(args)-1 < least || len(args)-1 > most {
		return fmt.Errorf("usage: kuorun %s", c.usage())
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	return c.run(environment{cfg, stdout}, args[1:])
}

func help(args []string, w io.Writer) error {
	if len(args) == 0 {
		usage(w)
		return nil
	}
	c, ok := find(args[0])
	if !ok {
		return fmt.Errorf("unknown command %q, run kuorun help", args[0])
	}
	fmt.Fprintf(w, "usage: kuorun %s\n\n%s\n", c.usage(), c.summary)
	return nil
}

func usage(w io.Writer) {
	fmt.Fprint(w, "Kuorun is an independent witness for transparency logs.\n\nusage: kuorun COMMAND [ARGUMENTS]\n")
	for _, group := range commands() {
		fmt.Fprintf(w, "\n%s\n", group.title)
		for _, c := range group.commands {
			fmt.Fprintf(w, "  %-44s %s\n", c.usage(), c.summary)
		}
	}
	fmt.Fprint(w, "\nSettings come from the environment. See docs/configuration.md.\n")
}
