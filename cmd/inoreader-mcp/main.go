package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/inoreader-mcp/inoreader-mcp/internal/auth"
	"github.com/inoreader-mcp/inoreader-mcp/internal/inoreader"
	"github.com/inoreader-mcp/inoreader-mcp/internal/keychain"
	"github.com/inoreader-mcp/inoreader-mcp/internal/mcp"
)

var version = "0.1.0"

func main() {
	os.Exit(runWithIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, nil, os.Getenv))
}

func runWithIO(
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	store keychain.Store,
	getenv func(string) string,
) int {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		printUsage(stderr)
		return 0
	}

	cmd := "serve"
	var subArgs []string
	if len(args) > 0 {
		if args[0] == "--read-only" {
			if len(args) > 1 && args[1] == "serve" {
				subArgs = append([]string{"--read-only"}, args[2:]...)
			} else {
				subArgs = args
			}
		} else {
			cmd = args[0]
			subArgs = args[1:]
		}
	}

	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "inoreader-mcp %s\n", version)
		return 0
	case "serve", "login", "logout", "status", "set-credentials", "delete-credentials":
		// Valid commands; proceed to per-command flag parsing before any keychain/config I/O.
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", sanitizeFlagToken(cmd))
		printUsage(stderr)
		return 2
	}

	// Parse and validate subcommand flags BEFORE constructing auth.Manager or touching OS keychain.
	var (
		readOnly    bool
		logoutAll   bool
		credID      string
		secretStdin bool
	)

	switch cmd {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&readOnly, "read-only", false, "disable mutating tools")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printUsage(stderr)
				return 0
			}
			fmt.Fprintf(stderr, "invalid flag for serve\n\n")
			printUsage(stderr)
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "unexpected arguments for serve\n\n")
			printUsage(stderr)
			return 2
		}

	case "logout":
		fs := flag.NewFlagSet("logout", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&logoutAll, "all", false, "also remove stored client credentials")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printUsage(stderr)
				return 0
			}
			fmt.Fprintf(stderr, "invalid flag for logout\n\n")
			printUsage(stderr)
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "unexpected arguments for logout\n\n")
			printUsage(stderr)
			return 2
		}

	case "set-credentials":
		fs := flag.NewFlagSet("set-credentials", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.StringVar(&credID, "id", "", "InoReader OAuth2 App ID")
		fs.BoolVar(&secretStdin, "secret-stdin", false, "read client secret from stdin")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printUsage(stderr)
				return 0
			}
			// Never echo raw flag values (in case a user passed --secret=VALUE).
			fmt.Fprintln(stderr, "invalid flag for set-credentials (note: pass the secret via interactive prompt or --secret-stdin, not as a CLI argument)")
			fmt.Fprintln(stderr)
			printUsage(stderr)
			return 2
		}
		if fs.NArg() > 0 {
			fmt.Fprintln(stderr, "unexpected arguments for set-credentials (pass the secret via interactive prompt or --secret-stdin)")
			fmt.Fprintln(stderr)
			printUsage(stderr)
			return 2
		}
		credID = strings.TrimSpace(credID)

	default:
		for _, a := range subArgs {
			if a == "-h" || a == "--help" {
				printUsage(stderr)
				return 0
			}
		}
		if len(subArgs) > 0 {
			fmt.Fprintf(stderr, "unexpected arguments for %s\n\n", cmd)
			printUsage(stderr)
			return 2
		}
	}

	// Only validate INOREADER_REDIRECT_URI on `login`, so a bad redirect URI
	// can never prevent `logout`, `delete-credentials`, `set-credentials`, `status`, or `serve`.
	// Also skip env client credentials on `set-credentials`, `delete-credentials`, and `logout`
	// so partial env vars never block keychain cleanup.
	mgr, err := newAuthManagerForCommand(cmd, store, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "login":
		tok, err := mgr.Login(ctx, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "login failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Authenticated with InoReader (scope: %s). Tokens saved to OS keychain.\n", tok.Scope)
		return 0

	case "logout":
		if err := mgr.Logout(); err != nil {
			fmt.Fprintf(stderr, "logout failed: %v\n", err)
			return 1
		}
		if logoutAll {
			if err := mgr.DeleteClientCredentials(); err != nil {
				fmt.Fprintf(stderr, "removed OAuth tokens, but failed to delete client credentials: %v\n", err)
				return 1
			}
			fmt.Fprintln(stderr, "Removed InoReader tokens and client credentials from OS keychain.")
			return 0
		}
		fmt.Fprintln(stderr, "Removed InoReader tokens from OS keychain.")
		if _, err := mgr.LoadClientCredentials(); err == nil {
			fmt.Fprintln(stderr, "Note: client credentials remain in OS keychain. Run `inoreader-mcp delete-credentials` or `inoreader-mcp logout --all` to remove them.")
		}
		return 0

	case "set-credentials":
		var credSecret string
		if secretStdin || !isTerminalReader(stdin) {
			if credID == "" {
				fmt.Fprintln(stderr, "--id is required when reading the client secret from stdin")
				fmt.Fprintln(stderr)
				printUsage(stderr)
				return 2
			}
			line, err := readLineLimited(stdin, 4096)
			if err != nil {
				fmt.Fprintf(stderr, "failed to read client secret from stdin: %v\n", err)
				return 1
			}
			credSecret = strings.TrimSpace(line)
		} else {
			if credID == "" {
				fmt.Fprint(stderr, "InoReader App ID (client_id): ")
				line, err := readLineLimited(stdin, 1024)
				if err != nil {
					fmt.Fprintf(stderr, "failed to read client_id: %v\n", err)
					return 1
				}
				credID = strings.TrimSpace(line)
			}
			sec, err := readSecretInteractive("InoReader App Key (client_secret): ", stderr)
			if err != nil {
				fmt.Fprintf(stderr, "failed to read client_secret: %v\n", err)
				return 1
			}
			credSecret = sec
		}

		if credID == "" || credSecret == "" {
			fmt.Fprintln(stderr, "both client_id and client_secret must be non-empty")
			fmt.Fprintln(stderr)
			printUsage(stderr)
			return 2
		}

		prevCreds, prevErr := mgr.LoadClientCredentials()
		if err := mgr.SaveClientCredentials(credID, credSecret); err != nil {
			fmt.Fprintf(stderr, "failed to save client credentials: %v\n", err)
			return 1
		}
		fmt.Fprintln(stderr, "Client credentials saved to OS keychain.")
		if prevErr == nil && prevCreds.ClientID != "" && prevCreds.ClientID != credID {
			if _, tokErr := mgr.LoadToken(); tokErr == nil {
				fmt.Fprintln(stderr, "Note: client_id changed while OAuth tokens exist in keychain. Run `inoreader-mcp login` to re-authenticate with the new app.")
			}
		}
		return 0

	case "delete-credentials":
		if err := mgr.DeleteClientCredentials(); err != nil {
			fmt.Fprintf(stderr, "failed to delete client credentials: %v\n", err)
			return 1
		}
		fmt.Fprintln(stderr, "Removed client credentials from OS keychain.")
		if _, tokErr := mgr.LoadToken(); tokErr == nil {
			fmt.Fprintln(stderr, "Note: OAuth session tokens remain in OS keychain. Run `inoreader-mcp logout` to end your local session.")
		}
		return 0

	case "status":
		credSource := mgr.ClientCredentialsSource()
		tok, err := mgr.LoadToken()
		if err != nil {
			if errors.Is(err, auth.ErrNotAuthenticated) {
				fmt.Fprintf(stderr, "Status: not authenticated (run `inoreader-mcp login`).\nClient credentials: %s\n", credSource)
				return 1
			}
			fmt.Fprintf(stderr, "status error: %v\n", err)
			return 1
		}
		expiry := "unknown"
		if !tok.ExpiresAt.IsZero() {
			expiry = tok.ExpiresAt.UTC().Format(time.RFC3339)
		}
		statusLine := "authenticated"
		if tok.IsExpired(time.Now()) {
			if tok.RefreshToken != "" && mgr.HasClientCredentials() {
				statusLine = "authenticated (access token expired; will auto-refresh)"
			} else {
				statusLine = "authenticated (access token expired; re-login or credentials required)"
			}
		}
		fmt.Fprintf(stderr, "Status: %s\nScope: %s\nExpires: %s\nRefresh token stored: %v\nClient credentials: %s\n",
			statusLine, tok.Scope, expiry, tok.RefreshToken != "", credSource)
		return 0

	case "serve":
		client, err := inoreader.NewClient(mgr, "", nil)
		if err != nil {
			fmt.Fprintf(stderr, "client init error: %v\n", err)
			return 1
		}
		srv := mcp.NewServer("inoreader-mcp", version)
		mcp.RegisterInoReaderTools(srv, client, mgr, mcp.ToolOptions{ReadOnly: readOnly})
		if err := srv.Serve(ctx, stdin, stdout, stderr); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(stderr, "server error: %v\n", err)
			return 1
		}
		return 0
	}

	return 0
}

func newAuthManagerForCommand(cmd string, store keychain.Store, getenv func(string) string) (*auth.Manager, error) {
	cfg := auth.Config{
		Store:                      store,
		DisableKeychainCredentials: isTruthyEnv(getenv("INOREADER_NO_KEYCHAIN_CREDENTIALS")),
	}
	switch cmd {
	case "set-credentials", "delete-credentials", "logout":
		// Do not require env client credentials or INOREADER_REDIRECT_URI for keychain maintenance.
		return auth.NewManager(cfg)
	case "login":
		cfg.ClientID = getenv("INOREADER_CLIENT_ID")
		cfg.ClientSecret = getenv("INOREADER_CLIENT_SECRET")
		cfg.RedirectURI = getenv("INOREADER_REDIRECT_URI")
		cfg.Scope = getenv("INOREADER_SCOPE")
		return auth.NewManager(cfg)
	default:
		// serve, status: do not fail on invalid INOREADER_REDIRECT_URI (only used by login).
		cfg.ClientID = getenv("INOREADER_CLIENT_ID")
		cfg.ClientSecret = getenv("INOREADER_CLIENT_SECRET")
		cfg.Scope = getenv("INOREADER_SCOPE")
		return auth.NewManager(cfg)
	}
}

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func readLineLimited(r io.Reader, maxBytes int64) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, maxBytes)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return line, nil
}

func sanitizeFlagToken(s string) string {
	if idx := strings.IndexByte(s, '='); idx >= 0 {
		s = s[:idx] + "=..."
	}
	if len(s) > 40 {
		s = s[:40] + "..."
	}
	return s
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `inoreader-mcp — Fast, low-memory InoReader MCP server (stdio)

Usage:
  inoreader-mcp [command] [flags]

Commands:
  serve [--read-only]                          Run the MCP stdio server (default; --read-only disables write tools)
  set-credentials [--id <id>] [--secret-stdin] Store OAuth2 client credentials in OS keychain (secret read via TTY prompt or stdin)
  delete-credentials                           Remove stored OAuth2 client credentials from OS keychain
  login                                        Authenticate via browser OAuth2 and store tokens in OS keychain
  logout [--all]                               Remove stored OAuth2 tokens (--all also removes client credentials)
  status                                       Show current authentication & credential status (no secrets printed)
  version                                      Print version

Environment Variables:
  INOREADER_CLIENT_ID               InoReader OAuth2 App ID (optional if stored via set-credentials; overrides keychain)
  INOREADER_CLIENT_SECRET           InoReader OAuth2 App Key (optional if stored via set-credentials; overrides keychain)
  INOREADER_REDIRECT_URI            Loopback callback URI for login (default: https://127.0.0.1:8787/callback)
  INOREADER_SCOPE                   OAuth2 scope (default: "read write")
  INOREADER_NO_KEYCHAIN_CREDENTIALS Set to 1/true to disable OS keychain client-credential fallback
`)
}
