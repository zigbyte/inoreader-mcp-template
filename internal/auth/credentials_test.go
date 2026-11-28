package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inoreader-mcp/inoreader-mcp/internal/keychain"
)

type countingStore struct {
	inner    keychain.Store
	getCalls atomic.Int32
	getErr   error
}

func (c *countingStore) Get(service, account string) ([]byte, error) {
	c.getCalls.Add(1)
	if c.getErr != nil {
		return nil, c.getErr
	}
	return c.inner.Get(service, account)
}

func (c *countingStore) Set(service, account string, secret []byte) error {
	return c.inner.Set(service, account, secret)
}

func (c *countingStore) Delete(service, account string) error {
	return c.inner.Delete(service, account)
}

func TestNewManagerRejectsPartialCredentials(t *testing.T) {
	if _, err := NewManager(Config{ClientID: "only-id", Store: keychain.NewMemoryStore()}); !errors.Is(err, ErrPartialClientCredentials) {
		t.Fatalf("expected ErrPartialClientCredentials for id-only, got %v", err)
	}
	if _, err := NewManager(Config{ClientSecret: "only-secret", Store: keychain.NewMemoryStore()}); !errors.Is(err, ErrPartialClientCredentials) {
		t.Fatalf("expected ErrPartialClientCredentials for secret-only, got %v", err)
	}
	// Whitespace-only counts as empty, so id + whitespace secret is partial.
	if _, err := NewManager(Config{ClientID: "id", ClientSecret: "   ", Store: keychain.NewMemoryStore()}); !errors.Is(err, ErrPartialClientCredentials) {
		t.Fatalf("expected ErrPartialClientCredentials for whitespace secret, got %v", err)
	}
}

func TestClientCredentialsRoundTripValidationAndIsolation(t *testing.T) {
	store := keychain.NewMemoryStore()
	mgr, err := NewManager(Config{Store: store})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Initially absent.
	if _, err := mgr.LoadClientCredentials(); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if mgr.ClientCredentialsSource() != "none" {
		t.Fatalf("expected source 'none', got %q", mgr.ClientCredentialsSource())
	}

	// Reject whitespace-only, control chars, and oversized values.
	badCases := [][2]string{
		{"", "secret"},
		{"id", ""},
		{"   ", "secret"},
		{"id", "   "},
		{"bad\nid", "secret"},
		{"id", "bad\x00secret"},
		{"id with space", "secret"},
		{strings.Repeat("a", maxClientCredBytes+1), "secret"},
	}
	for _, tc := range badCases {
		if err := mgr.SaveClientCredentials(tc[0], tc[1]); err == nil {
			t.Errorf("expected error for invalid credentials (%q, %q)", tc[0], tc[1])
		}
	}

	// Seed an OAuth token to verify isolation between accounts.
	tokBytes, _ := json.Marshal(Token{AccessToken: "tok-keep", RefreshToken: "ref-keep"})
	if err := store.Set(keychain.ServiceName, keychain.DefaultAccount, tokBytes); err != nil {
		t.Fatalf("seed token: %v", err)
	}

	// Save with surrounding whitespace -> trimmed cleanly.
	if err := mgr.SaveClientCredentials("  app-123  ", "  sec-456\n"); err != nil {
		t.Fatalf("SaveClientCredentials: %v", err)
	}
	if !mgr.HasClientCredentials() || mgr.ClientCredentialsSource() != "keychain" {
		t.Fatalf("expected keychain credentials active, got has=%v source=%q", mgr.HasClientCredentials(), mgr.ClientCredentialsSource())
	}
	got, err := mgr.LoadClientCredentials()
	if err != nil || got.ClientID != "app-123" || got.ClientSecret != "sec-456" {
		t.Fatalf("unexpected loaded credentials: %+v, %v", got, err)
	}

	// DeleteClientCredentials removes only client-credentials, leaving oauth-tokens intact.
	if err := mgr.DeleteClientCredentials(); err != nil {
		t.Fatalf("DeleteClientCredentials: %v", err)
	}
	if mgr.HasClientCredentials() || mgr.ClientCredentialsSource() != "none" {
		t.Fatalf("expected credentials cleared after delete")
	}
	tok, err := mgr.LoadToken()
	if err != nil || tok.AccessToken != "tok-keep" {
		t.Fatalf("OAuth token was unexpectedly affected: %+v, %v", tok, err)
	}
}

func TestLoadClientCredentialsCorruptAndStoreErrors(t *testing.T) {
	store := keychain.NewMemoryStore()
	_ = store.Set(keychain.ServiceName, keychain.ClientCredentialsAccount, []byte(`{not-json-SECRET_LEAK`))
	mgr, _ := NewManager(Config{Store: store})

	_, err := mgr.LoadClientCredentials()
	if err == nil {
		t.Fatal("expected error for corrupt JSON")
	}
	if strings.Contains(err.Error(), "SECRET_LEAK") {
		t.Fatalf("corrupt JSON error leaked payload contents: %v", err)
	}

	cs := &countingStore{inner: keychain.NewMemoryStore(), getErr: errors.New("keychain locked")}
	mgr2, _ := NewManager(Config{Store: cs})
	if _, err := mgr2.LoadClientCredentials(); err == nil || errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("expected non-ErrNotFound error on locked keychain, got %v", err)
	}
}

func TestLazyKeychainLoadingAndRefresh(t *testing.T) {
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "kc-id" || r.Form.Get("client_secret") != "kc-secret" {
			t.Errorf("unexpected client creds sent to token endpoint: id=%q secret=%q", r.Form.Get("client_id"), r.Form.Get("client_secret"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "refreshed-from-keychain",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer tokenSrv.Close()

	mem := keychain.NewMemoryStore()
	credPayload, _ := json.Marshal(ClientCredentials{ClientID: "kc-id", ClientSecret: "kc-secret"})
	_ = mem.Set(keychain.ServiceName, keychain.ClientCredentialsAccount, credPayload)

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	expiredTok, _ := json.Marshal(Token{
		AccessToken:  "expired-tok",
		RefreshToken: "ref-tok",
		ExpiresAt:    now.Add(-time.Minute),
	})
	_ = mem.Set(keychain.ServiceName, keychain.DefaultAccount, expiredTok)

	cs := &countingStore{inner: mem}
	mgr, err := NewManager(Config{
		TokenURL: tokenSrv.URL,
		Store:    cs,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// NewManager must NOT touch the keychain eagerly on startup.
	if got := cs.getCalls.Load(); got != 0 {
		t.Fatalf("expected 0 keychain Get calls at NewManager startup, got %d", got)
	}

	// GetAccessToken lazily loads token + client credentials and refreshes cleanly.
	access, err := mgr.GetAccessToken(context.Background())
	if err != nil {
		t.Fatalf("GetAccessToken: %v", err)
	}
	if access != "refreshed-from-keychain" {
		t.Fatalf("unexpected access token: %q", access)
	}
	if mgr.ClientCredentialsSource() != "keychain" {
		t.Fatalf("expected source 'keychain', got %q", mgr.ClientCredentialsSource())
	}

	// DisableKeychainCredentials blocks fallback.
	mgrDisabled, err := NewManager(Config{
		Store:                      mem,
		DisableKeychainCredentials: true,
	})
	if err != nil {
		t.Fatalf("NewManager disabled: %v", err)
	}
	if mgrDisabled.HasClientCredentials() {
		t.Fatal("expected HasClientCredentials=false when DisableKeychainCredentials=true")
	}
}
