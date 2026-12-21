package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sentriq/sentriq/apps/api/internal/auditlog"
	"github.com/sentriq/sentriq/apps/api/internal/database"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

const (
	exitOK         = 0
	exitRuntimeErr = 1
	exitUsageErr   = 2
)

type cliOutput struct {
	Status        string `json:"status"`
	Action        string `json:"action"`
	UserID        string `json:"user_id"`
	Email         string `json:"email"`
	FullName      string `json:"full_name"`
	Role          string `json:"role"`
	AccountStatus string `json:"account_status"`
	AuditEvent    string `json:"audit_event"`
}

// Run executes sentriq-cli with injectable I/O and environment hooks for
// deterministic testing without leaking secrets into arguments or logs.
func Run(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	isTerminal func() bool,
	readTermPassword func() ([]byte, error),
) int {
	if len(args) == 0 || isHelpArg(args[0]) {
		printUsage(stdout)
		if len(args) == 0 {
			return exitUsageErr
		}
		return exitOK
	}

	// Strictly reject any attempt to pass passwords via process arguments before flag parsing
	// so secret values never appear in error messages or logs.
	if hasForbiddenPasswordArg(args) {
		_, _ = fmt.Fprintln(stderr, "security error: passing password via command-line arguments is prohibited; use --password-stdin, interactive TTY prompt, or SENTRIQ_USER_PASSWORD")
		return exitUsageErr
	}

	subcmd := args[0]
	switch subcmd {
	case "seed-user":
		return runUserCommand(ctx, true, args[1:], stdin, stdout, stderr, getenv, isTerminal, readTermPassword)
	case "provision-user":
		return runUserCommand(ctx, false, args[1:], stdin, stdout, stderr, getenv, isTerminal, readTermPassword)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n\n", subcmd)
		printUsage(stderr)
		return exitUsageErr
	}
}

func runUserCommand(
	ctx context.Context,
	isSeed bool,
	subArgs []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	isTerminal func() bool,
	readTermPassword func() ([]byte, error),
) int {
	cmdName := "provision-user"
	if isSeed {
		cmdName = "seed-user"
	}

	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	email := fs.String("email", "", "QA Engineer email address (required)")
	fullName := fs.String("full-name", "", "QA Engineer full name (required)")
	passwordStdin := fs.Bool("password-stdin", false, "Read password from standard input")
	var invitedBy *string
	if !isSeed {
		invitedBy = fs.String("invited-by", "", "Optional UUID of existing QA Engineer performing provisioning")
	}

	if err := fs.Parse(subArgs); err != nil {
		_, _ = fmt.Fprintf(stderr, "flag error for %s: %v\n", cmdName, err)
		return exitUsageErr
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected positional arguments for %s\n", cmdName)
		return exitUsageErr
	}
	if strings.TrimSpace(*email) == "" || strings.TrimSpace(*fullName) == "" {
		_, _ = fmt.Fprintf(stderr, "usage error: --email and --full-name are required for %s\n", cmdName)
		return exitUsageErr
	}

	dsn := strings.TrimSpace(getenv("SENTRIQ_DB_DSN"))
	if dsn == "" {
		_, _ = fmt.Fprintln(stderr, "configuration error: SENTRIQ_DB_DSN environment variable is required")
		return exitUsageErr
	}

	password, err := readPasswordSecurely(*passwordStdin, stdin, stderr, getenv, isTerminal, readTermPassword)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "password input error: %v\n", err)
		return exitUsageErr
	}

	db, err := database.Open(ctx, dsn)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "database connection error: %v\n", err)
		return exitRuntimeErr
	}
	defer func() {
		_ = db.Close()
	}()

	auditSvc, err := auditlog.New(db)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init auditlog service: %v\n", err)
		return exitRuntimeErr
	}
	provSvc, err := user.NewProvisioningService(db, nil, auditSvc)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init provisioning service: %v\n", err)
		return exitRuntimeErr
	}

	input := user.ProvisionInput{
		Email:     *email,
		FullName:  *fullName,
		Password:  password,
		InvitedBy: invitedBy,
	}

	var (
		created    user.User
		auditEvent string
	)
	if isSeed {
		created, err = provSvc.SeedFirstUser(ctx, input)
		auditEvent = "user.seeded"
	} else {
		created, err = provSvc.ProvisionUser(ctx, input)
		auditEvent = "user.provisioned"
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s failed: %v\n", cmdName, err)
		return exitRuntimeErr
	}

	out := cliOutput{
		Status:        "ok",
		Action:        cmdName,
		UserID:        created.ID,
		Email:         created.Email,
		FullName:      created.FullName,
		Role:          created.Role,
		AccountStatus: created.AccountStatus,
		AuditEvent:    auditEvent,
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		_, _ = fmt.Fprintf(stderr, "encode output: %v\n", err)
		return exitRuntimeErr
	}
	return exitOK
}

func readPasswordSecurely(
	forceStdin bool,
	stdin io.Reader,
	stderr io.Writer,
	getenv func(string) string,
	isTerminal func() bool,
	readTermPassword func() ([]byte, error),
) (string, error) {
	if forceStdin {
		return readSingleLinePassword(stdin)
	}

	if envPw := getenv("SENTRIQ_USER_PASSWORD"); envPw != "" {
		return strings.TrimRight(envPw, "\r\n"), nil
	}

	if isTerminal != nil && isTerminal() && readTermPassword != nil {
		_, _ = fmt.Fprint(stderr, "Enter QA Engineer password: ")
		first, err := readTermPassword()
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read terminal password: %w", err)
		}

		_, _ = fmt.Fprint(stderr, "Confirm QA Engineer password: ")
		second, err := readTermPassword()
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read password confirmation: %w", err)
		}

		if string(first) != string(second) {
			return "", errors.New("password confirmation does not match")
		}
		return string(first), nil
	}

	if stdin != nil {
		return readSingleLinePassword(stdin)
	}

	return "", errors.New("no password supplied (use --password-stdin, interactive TTY, or SENTRIQ_USER_PASSWORD)")
}

func readSingleLinePassword(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("stdin is not available")
	}
	reader := bufio.NewReader(io.LimitReader(r, 1024))
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	cleaned := strings.TrimRight(line, "\r\n")
	if cleaned == "" {
		return "", errors.New("password read from stdin is empty")
	}
	return cleaned, nil
}

func hasForbiddenPasswordArg(args []string) bool {
	for _, raw := range args {
		lower := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case lower == "-password",
			lower == "--password",
			lower == "-pass",
			lower == "--pass",
			lower == "-p",
			strings.HasPrefix(lower, "-password="),
			strings.HasPrefix(lower, "--password="),
			strings.HasPrefix(lower, "-pass="),
			strings.HasPrefix(lower, "--pass="):
			return true
		}
	}
	return false
}

func isHelpArg(arg string) bool {
	switch strings.TrimSpace(arg) {
	case "help", "-h", "--help":
		return true
	default:
		return false
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  sentriq-cli seed-user --email <email> --full-name "<name>" [--password-stdin]
  sentriq-cli provision-user --email <email> --full-name "<name>" [--invited-by <uuid>] [--password-stdin]

Password Supply (never pass via CLI arguments):
  1. Pipe via standard input with --password-stdin
  2. Interactive masked terminal prompt (TTY)
  3. SENTRIQ_USER_PASSWORD environment variable`)
}
