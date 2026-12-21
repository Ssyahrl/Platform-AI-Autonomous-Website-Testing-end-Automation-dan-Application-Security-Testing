// Command cli (sentriq-cli) provides administrative host commands for seeding
// the initial QA Engineer account and provisioning additional QA Engineer
// accounts without exposing public self-registration (ADR-012).
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := Run(
		ctx,
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
		os.Getenv,
		func() bool {
			return term.IsTerminal(int(os.Stdin.Fd())) // #nosec G115 -- OS file descriptor fits int
		},
		func() ([]byte, error) {
			return term.ReadPassword(int(os.Stdin.Fd())) // #nosec G115 -- OS file descriptor fits int
		},
	)
	os.Exit(code)
}
