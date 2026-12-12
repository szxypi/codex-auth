package codex

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/szxypi/codex-auth/internal/backup"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return header + "." + payload + ".sig"
}

func TestParseAuthFileAndClaims(t *testing.T) {
	exp := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC).Unix()
	idTok := makeTestJWT(t, map[string]any{
		"sub":   "auth0|user123",
		"email": "alice@example.com",
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "org-acct-1",
			"chatgpt_plan_type":  "team",
			"organizations": []map[string]any{
				{"id": "org-acct-1", "title": "Acme Team", "is_default": true},
			},
		},
	})
	accessTok := makeTestJWT(t, map[string]any{
		"sub": "auth0|user123",
		"exp": exp,
	})
	raw, err := json.Marshal(AuthFile{
		AuthMode: AuthModeChatGPT,
		Tokens: &TokenPair{
			IDToken:      idTok,
			AccessToken:  accessTok,
			RefreshToken: "rt_secret_123",
			AccountID:    "org-acct-1",
		},
		LastRefresh: "2026-12-12T10:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}

	af, err := ParseAuthFile(raw)
	if err != nil {
		t.Fatalf("ParseAuthFile failed: %v", err)
	}
	if af.IsAPIKey() {
		t.Fatal("expected ChatGPT OAuth mode, got API key")
	}
	if af.Email() != "alice@example.com" {
		t.Fatalf("unexpected email: %q", af.Email())
	}
	if af.Subject() != "auth0|user123" {
		t.Fatalf("unexpected sub: %q", af.Subject())
	}
	if af.AccountID() != "org-acct-1" {
		t.Fatalf("unexpected account_id: %q", af.AccountID())
	}
	if af.OrgTitle() != "Acme Team" {
		t.Fatalf("unexpected org title: %q", af.OrgTitle())
	}
	if af.PlanType() != "team" || FormatPlanLabel(af.PlanType()) != "Team" {
		t.Fatalf("unexpected plan: %q", af.PlanType())
	}
	gotExp, ok := af.ExpiryTime()
	if !ok || gotExp.Unix() != exp {
		t.Fatalf("unexpected expiry: %v (%v)", gotExp, ok)
	}
	if af.Expired(time.Unix(exp-10, 0)) {
		t.Fatal("expected token not expired")
	}
	if !af.Expired(time.Unix(exp+10, 0)) {
		t.Fatal("expected token expired")
	}
}

func TestParseAPIKeyAuth(t *testing.T) {
	raw, err := NewAPIKeyAuthJSON("sk-proj-1234567890abcdef")
	if err != nil {
		t.Fatal(err)
	}
	af, err := ParseAuthFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !af.IsAPIKey() {
		t.Fatal("expected API key auth")
	}
	if af.KeyPreview() != "sk-proj...cdef" {
		t.Fatalf("unexpected key preview: %q", af.KeyPreview())
	}
	if af.Expired(time.Now()) {
		t.Fatal("API keys should not report expired")
	}
}

func TestParseStoreMode(t *testing.T) {
	cases := []struct {
		toml string
		want StoreMode
	}{
		{"", StoreModeFile},
		{"model = \"gpt-6.3-astra\"\ncli_auth_credentials_store = \"keyring\"\n", StoreModeKeyring},
		{"cli_auth_credentials_store = 'auto' # comment\n", StoreModeAuto},
		{"[tui]\ncli_auth_credentials_store = \"keyring\"\n", StoreModeFile},
	}
	for _, tc := range cases {
		if got := parseStoreMode([]byte(tc.toml)); got != tc.want {
			t.Fatalf("parseStoreMode(%q) = %q, want %q", tc.toml, got, tc.want)
		}
	}
}

func TestSnapshotVaultAndStorageRoundTrip(t *testing.T) {
	dir := t.TempDir()
	vault := NewSnapshotVault(filepath.Join(dir, "encryption.key"))
	plain := []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"sk-test-12345"}`)
	enc, err := vault.Encode(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !vault.IsEncrypted(enc) {
		t.Fatal("expected encrypted prefix")
	}
	dec, err := vault.Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != string(plain) {
		t.Fatalf("round-trip mismatch: %q != %q", dec, plain)
	}

	bStore := backup.New(filepath.Join(dir, "backups"))
	bStore.SetCodec(vault)
	storage := &Storage{
		CodexHome: dir,
		FilePath:  filepath.Join(dir, "auth.json"),
		Mode:      StoreModeFile,
		NoKeyring: true,
		Backup:    bStore,
	}
	if rep := storage.Write(plain); !rep.OK() {
		t.Fatalf("write failed: %v", rep.Error())
	}
	res, err := storage.Read()
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if res.Source != SourceFile {
		t.Fatalf("expected file source, got %q", res.Source)
	}
	if err := storage.Delete(); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if _, err := storage.Read(); err != ErrNoCredentials {
		t.Fatalf("expected ErrNoCredentials after delete, got %v", err)
	}
}
