package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/inoreader-mcp/inoreader-mcp/internal/auth"
	"github.com/inoreader-mcp/inoreader-mcp/internal/keychain"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string {
		if m == nil {
			return ""
		}
		return m[k]
	}
}

func TestSetCredentialsStdinAndRejectsCLISecretWithoutEcho(t *testing.T) {
	store := keychain.NewMemoryStore()

	// 1. Passing --secret=SUPER_SECRET must fail with exit 2 and NEVER echo SUPER_SECRET.
	var stdout, stderr bytes.Buffer
	code := runWithIO(
		[]string{"set-credentials", "--id", "my-app", "--secret=SUPER_SECRET_VALUE"},
		strings.NewReader(""),
		&stdout,
		&stderr,
		store,
		mapEnv(nil),
	)
	if code != 2 {
		t.Fatalf("expected exit 2 for --secret flag, got %d (stderr=%q)", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "SUPER_SECRET_VALUE") || strings.Contains(stdout.String(), "SUPER_SECRET_VALUE") {
		t.Fatalf("secret was echoed in error output: %q", stderr.String())
	}

	// 2. Missing --id with --secret-stdin fails with exit 2.
	stderr.Reset()
	code = runWithIO(
		[]string{"set-credentials", "--secret-stdin"},
		strings.NewReader("my-secret\n"),
		&stdout,
		&stderr,
		store,
		mapEnv(nil),
	)
	if code != 2 {
		t.Fatalf("expected exit 2 when --id missing, got %d", code)
	}

	// 3. Valid --id + --secret-stdin saves to keychain.
	stderr.Reset()
	code = runWithIO(
		[]string{"set-credentials", "--id", "app-id-1", "--secret-stdin"},
		strings.NewReader("app-secret-1\n"),
		&stdout,
		&stderr,
		store,
		mapEnv(nil),
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "app-secret-1") {
		t.Fatalf("secret leaked to stderr: %q", stderr.String())
	}

	// 4. status reflects Client credentials: keychain (even when not logged in).
	stderr.Reset()
	code = runWithIO([]string{"status"}, strings.NewReader(""), &stdout, &stderr, store, mapEnv(nil))
	if code != 1 {
		t.Fatalf("expected exit 1 when unauthenticated, got %d", code)
	}
	if !strings.Contains(stderr.String(), "Client credentials: keychain") {
		t.Fatalf("expected keychain source in status output, got: %q", stderr.String())
	}
}

func TestCredentialLifecycleWarningsAndLogoutAll(t *testing.T) {
	store := keychain.NewMemoryStore()

	// Seed both client credentials and OAuth tokens.
	credBytes, _ := json.Marshal(auth.ClientCredentials{ClientID: "app-old", ClientSecret: "sec-old"})
	_ = store.Set(keychain.ServiceName, keychain.ClientCredentialsAccount, credBytes)
	tokBytes, _ := json.Marshal(auth.Token{
		AccessToken:  "live-access",
		RefreshToken: "live-refresh",
		Scope:        "read write",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	_ = store.Set(keychain.ServiceName, keychain.DefaultAccount, tokBytes)

	var stdout, stderr bytes.Buffer

	// Switching client_id warns that existing OAuth tokens remain.
	code := runWithIO(
		[]string{"set-credentials", "--id", "app-new", "--secret-stdin"},
		strings.NewReader("sec-new\n"),
		&stdout,
		&stderr,
		store,
		mapEnv(nil),
	)
	if code != 0 {
		t.Fatalf("set-credentials failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "client_id changed") {
		t.Fatalf("expected warning when switching client_id with live tokens, got: %q", stderr.String())
	}

	// delete-credentials warns that OAuth tokens still exist.
	stderr.Reset()
	code = runWithIO([]string{"delete-credentials"}, strings.NewReader(""), &stdout, &stderr, store, mapEnv(nil))
	if code != 0 {
		t.Fatalf("delete-credentials failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "OAuth session tokens remain") {
		t.Fatalf("expected warning about remaining OAuth tokens, got: %q", stderr.String())
	}

	// Re-save client credentials, then run `logout` (without --all) -> warns client credentials remain.
	_ = store.Set(keychain.ServiceName, keychain.ClientCredentialsAccount, credBytes)
	stderr.Reset()
	code = runWithIO([]string{"logout"}, strings.NewReader(""), &stdout, &stderr, store, mapEnv(nil))
	if code != 0 {
		t.Fatalf("logout failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "client credentials remain") {
		t.Fatalf("expected note about remaining client credentials, got: %q", stderr.String())
	}

	// Re-seed both, then run `logout --all` -> removes BOTH.
	_ = store.Set(keychain.ServiceName, keychain.DefaultAccount, tokBytes)
	stderr.Reset()
	code = runWithIO([]string{"logout", "--all"}, strings.NewReader(""), &stdout, &stderr, store, mapEnv(nil))
	if code != 0 {
		t.Fatalf("logout --all failed: %d %s", code, stderr.String())
	}
	if _, err := store.Get(keychain.ServiceName, keychain.ClientCredentialsAccount); err != keychain.ErrNotFound {
		t.Fatalf("expected client credentials deleted by logout --all, got %v", err)
	}
	if _, err := store.Get(keychain.ServiceName, keychain.DefaultAccount); err != keychain.ErrNotFound {
		t.Fatalf("expected tokens deleted by logout --all, got %v", err)
	}
}

func TestBadRedirectURIAndPartialEnvBehavior(t *testing.T) {
	store := keychain.NewMemoryStore()
	var stdout, stderr bytes.Buffer

	// Invalid INOREADER_REDIRECT_URI must NOT block logout or delete-credentials.
	badEnv := mapEnv(map[string]string{
		"INOREADER_REDIRECT_URI": "not-a-valid-uri",
		"INOREADER_CLIENT_ID":    "only-one-set",
	})
	if code := runWithIO([]string{"logout"}, strings.NewReader(""), &stdout, &stderr, store, badEnv); code != 0 {
		t.Fatalf("expected logout to succeed despite bad env vars, got %d (%s)", code, stderr.String())
	}
	stderr.Reset()
	if code := runWithIO([]string{"delete-credentials"}, strings.NewReader(""), &stdout, &stderr, store, badEnv); code != 0 {
		t.Fatalf("expected delete-credentials to succeed despite bad env vars, got %d (%s)", code, stderr.String())
	}

	// Partial env vars must fail closed on `status`.
	stderr.Reset()
	partialEnv := mapEnv(map[string]string{
		"INOREADER_CLIENT_ID": "only-id",
	})
	if code := runWithIO([]string{"status"}, strings.NewReader(""), &stdout, &stderr, store, partialEnv); code != 1 {
		t.Fatalf("expected exit 1 for partial env vars on status, got %d (%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "partial client credentials") {
		t.Fatalf("expected partial credentials error, got: %q", stderr.String())
	}
}
