package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/szxypi/codex-auth/internal/backup"
	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
	"github.com/szxypi/codex-auth/internal/usage"
)

type fakeUsageProvider struct {
	byEmail map[string]usage.Full
}

func (f *fakeUsageProvider) Fetch(ctx context.Context, key string, token *codex.AuthFile) (usage.Snapshot, error) {
	full, err := f.FetchFull(ctx, key, token)
	return full.Snapshot, err
}

func (f *fakeUsageProvider) FetchGroups(ctx context.Context, token *codex.AuthFile) (usage.Groups, error) {
	full, err := f.FetchFull(ctx, "", token)
	return full.Groups, err
}

func (f *fakeUsageProvider) FetchFull(ctx context.Context, key string, token *codex.AuthFile) (usage.Full, error) {
	if token == nil {
		return usage.Full{}, usage.ErrMissingAuth
	}
	if token.IsAPIKey() {
		return usage.Full{}, usage.ErrUnsupported
	}
	if f != nil {
		if full, ok := f.byEmail[token.Email()]; ok {
			return full, nil
		}
	}
	return usage.Full{
		Snapshot: usage.Snapshot{Plan: "Plus", UpdatedAt: time.Now()},
		Groups:   usage.Groups{Plan: "Plus", UpdatedAt: time.Now()},
	}, nil
}

func makeCLIAuthJSON(t *testing.T, sub, email, accountID, orgName, plan, refresh string, exp time.Time) []byte {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	idPayload, _ := json.Marshal(map[string]any{
		"sub":   sub,
		"email": email,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  plan,
			"organizations": []map[string]any{
				{"id": accountID, "title": orgName},
			},
		},
	})
	accPayload, _ := json.Marshal(map[string]any{
		"sub": sub,
		"exp": exp.Unix(),
	})
	idTok := header + "." + base64.RawURLEncoding.EncodeToString(idPayload) + ".sig"
	accTok := header + "." + base64.RawURLEncoding.EncodeToString(accPayload) + ".sig"
	raw, err := json.MarshalIndent(codex.AuthFile{
		AuthMode: codex.AuthModeChatGPT,
		Tokens: &codex.TokenPair{
			IDToken:      idTok,
			AccessToken:  accTok,
			RefreshToken: refresh,
			AccountID:    accountID,
		},
		LastRefresh: time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func newTestApp(t *testing.T) (*App, string, string, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	tmp := t.TempDir()
	storeDir := filepath.Join(tmp, "codex-auth")
	codexHome := filepath.Join(tmp, ".codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	store := registry.NewStore(storeDir)
	storage := &codex.Storage{
		CodexHome:  codexHome,
		ConfigPath: filepath.Join(codexHome, "config.toml"),
		FilePath:   filepath.Join(codexHome, "auth.json"),
		Service:    codex.KeyringService,
		User:       codex.KeyringAccountKey(codexHome),
		Mode:       codex.StoreModeFile,
		NoKeyring:  true,
		Backup:     store.Backups,
	}
	var out, errOut bytes.Buffer
	app := &App{
		In:          strings.NewReader(""),
		Out:         &out,
		Err:         &errOut,
		Store:       store,
		Storage:     storage,
		Now:         time.Now,
		Width:       120,
		Height:      24,
		DirectStdio: false,
	}
	return app, storeDir, codexHome, &out, &errOut
}

func runApp(t *testing.T, app *App, out, errOut *bytes.Buffer, args ...string) (int, string, string) {
	t.Helper()
	out.Reset()
	errOut.Reset()
	app.JSON = false
	app.NoColor = false
	app.Command = ""
	code := app.Run(args)
	return code, out.String(), errOut.String()
}

func TestAddListSwitchRotateRemoveWorkflow(t *testing.T) {
	app, _, codexHome, out, errOut := newTestApp(t)
	now := time.Now().UTC()
	raw1 := makeCLIAuthJSON(t, "sub-1", "alice@example.com", "ws-1", "Personal", "plus", "rt-1", now.Add(time.Hour))
	raw2 := makeCLIAuthJSON(t, "sub-2", "bob@example.com", "ws-2", "Work Team", "team", "rt-2", now.Add(time.Hour))

	resetSoon := now.Add(2 * time.Hour)
	prov := &fakeUsageProvider{
		byEmail: map[string]usage.Full{
			"alice@example.com": {
				Snapshot: usage.Snapshot{
					Plan:      "Plus",
					FiveHour:  &usage.Window{RemainingPercent: 0, ResetsAt: &resetSoon, Group: "Codex"},
					Weekly:    &usage.Window{RemainingPercent: 80, ResetsAt: &resetSoon, Group: "Codex"},
					UpdatedAt: now,
				},
				Groups: usage.Groups{
					Plan: "Plus",
					Groups: []usage.Group{{
						Name: "Codex",
						Buckets: []usage.Bucket{
							{ID: "5h", Window: "5h", RemainingPercent: 0, ResetTime: &resetSoon},
							{ID: "weekly", Window: "weekly", RemainingPercent: 80, ResetTime: &resetSoon},
						},
					}},
				},
			},
			"bob@example.com": {
				Snapshot: usage.Snapshot{
					Plan:      "Team",
					FiveHour:  &usage.Window{RemainingPercent: 90, ResetsAt: &resetSoon, Group: "Codex"},
					Weekly:    &usage.Window{RemainingPercent: 95, ResetsAt: &resetSoon, Group: "Codex"},
					UpdatedAt: now,
				},
				Groups: usage.Groups{
					Plan: "Team",
					Groups: []usage.Group{{
						Name: "Codex",
						Buckets: []usage.Bucket{
							{ID: "5h", Window: "5h", RemainingPercent: 90, ResetTime: &resetSoon},
							{ID: "weekly", Window: "weekly", RemainingPercent: 95, ResetTime: &resetSoon},
						},
					}},
				},
			},
		},
	}
	app.Usage = prov
	app.UsageFull = prov
	app.UsageGroups = prov

	// Write first live auth.json and add it.
	if err := os.WriteFile(filepath.Join(codexHome, "auth.json"), raw1, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runApp(t, app, out, errOut, "add", "--alias", "alice")
	if code != 0 {
		t.Fatalf("add alice failed (%d): %s %s", code, stdout, stderr)
	}

	// Import second account from file.
	impFile := filepath.Join(t.TempDir(), "bob.json")
	if err := os.WriteFile(impFile, raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runApp(t, app, out, errOut, "import", impFile, "--alias", "bob")
	if code != 0 {
		t.Fatalf("import bob failed (%d): %s %s", code, stdout, stderr)
	}

	// List --json
	code, stdout, stderr = runApp(t, app, out, errOut, "--json", "list")
	if code != 0 {
		t.Fatalf("list --json failed (%d): %s %s", code, stdout, stderr)
	}
	var listEnv Envelope
	if err := json.Unmarshal([]byte(stdout), &listEnv); err != nil {
		t.Fatalf("invalid list JSON: %v\n%s", err, stdout)
	}

	// Rotate should switch from exhausted alice to healthy bob.
	code, stdout, stderr = runApp(t, app, out, errOut, "rotate")
	if code != 0 || !strings.Contains(stdout, "Rotated to bob") {
		t.Fatalf("rotate failed (%d): %s %s", code, stdout, stderr)
	}

	// Second rotate should say bob is healthy.
	code, stdout, stderr = runApp(t, app, out, errOut, "rotate")
	if code != 0 || !strings.Contains(stdout, "healthy") {
		t.Fatalf("expected healthy no-op rotate, got (%d): %s %s", code, stdout, stderr)
	}

	// switch - should return to alice.
	code, stdout, stderr = runApp(t, app, out, errOut, "switch", "-")
	if code != 0 || !strings.Contains(stdout, "Switched to alice") {
		t.Fatalf("switch - failed (%d): %s %s", code, stdout, stderr)
	}

	// current should reflect alice.
	code, stdout, stderr = runApp(t, app, out, errOut, "current")
	if code != 0 || !strings.Contains(stdout, "alice@example.com") {
		t.Fatalf("current failed (%d): %s %s", code, stdout, stderr)
	}

	// export + purge + remove
	expDir := filepath.Join(t.TempDir(), "out")
	code, stdout, stderr = runApp(t, app, out, errOut, "export", "--dir", expDir)
	if code != 0 || !strings.Contains(stdout, "Exported 2 account(s)") {
		t.Fatalf("export failed (%d): %s %s", code, stdout, stderr)
	}

	code, stdout, stderr = runApp(t, app, out, errOut, "import", "--purge")
	if code != 0 || !strings.Contains(stdout, "Rebuilt registry") {
		t.Fatalf("import --purge failed (%d): %s %s", code, stdout, stderr)
	}

	code, stdout, stderr = runApp(t, app, out, errOut, "remove", "alice", "--logout", "--yes")
	if code != 0 || !strings.Contains(stdout, "Removed alice") {
		t.Fatalf("remove --logout failed (%d): %s %s", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(codexHome, "auth.json")); !os.IsNotExist(err) {
		t.Fatalf("expected live auth.json removed on --logout")
	}
}

func TestRunProfileIsolationAndTokenSync(t *testing.T) {
	app, _, codexHome, out, errOut := newTestApp(t)
	now := time.Now().UTC()
	rawOld := makeCLIAuthJSON(t, "sub-1", "alice@example.com", "ws-1", "Personal", "plus", "rt-1", now.Add(time.Hour))
	rawNew := makeCLIAuthJSON(t, "sub-1", "alice@example.com", "ws-1", "Personal", "plus", "rt-1", now.Add(3*time.Hour))

	res, err := app.Store.Upsert(rawOld, "work", true)
	if err != nil {
		t.Fatal(err)
	}

	// Seed shared config, skills, and sessions in ~/.codex.
	if err := os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte("model = \"gpt-6.3-astra\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexHome, "glm.config.toml"), []byte("model = \"glm\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(codexHome, "skills", "my-skill"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(codexHome, "packages", "app-server-daemon"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(codexHome, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Pre-populate profile with newer refreshed token to verify sync-back to store,
	// plus an uninitialized empty packages/app-server-daemon directory that should be replaced.
	profDir := app.Store.ProfileDir(res.Account.ID)
	if err := os.MkdirAll(filepath.Join(profDir, "packages", "app-server-daemon"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profDir, "auth.json"), rawNew, 0o600); err != nil {
		t.Fatal(err)
	}

	var gotEnv []string
	var gotArgs []string
	app.ExecCodex = func(binary string, args []string, env []string) (int, error) {
		gotArgs = args
		gotEnv = env
		return 0, nil
	}

	code, stdout, stderr := runApp(t, app, out, errOut, "run", "work", "--", "exec", "hi")
	if code != 0 {
		t.Fatalf("run failed (%d): %s %s", code, stdout, stderr)
	}
	if len(gotArgs) != 2 || gotArgs[0] != "exec" || gotArgs[1] != "hi" {
		t.Fatalf("unexpected passthrough args: %v", gotArgs)
	}
	hasCodexHome := false
	for _, e := range gotEnv {
		if e == "CODEX_HOME="+profDir {
			hasCodexHome = true
		}
	}
	if !hasCodexHome {
		t.Fatalf("expected CODEX_HOME=%s in run env", profDir)
	}
	if _, err := os.Lstat(filepath.Join(profDir, "glm.config.toml")); err != nil {
		t.Fatalf("expected glm.config.toml symlinked: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(profDir, "skills", "my-skill")); err != nil {
		t.Fatalf("expected skill symlinked: %v", err)
	}
	if info, err := os.Lstat(filepath.Join(profDir, "packages")); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected packages symlinked (err=%v)", err)
	}
	if _, err := os.Lstat(filepath.Join(profDir, "sessions")); err != nil {
		t.Fatalf("expected sessions symlinked: %v", err)
	}

	// Verify newer profile token synced back to encrypted store.
	syncedRaw, err := app.Store.LoadToken(res.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(syncedRaw) != string(rawNew) {
		t.Fatalf("expected newer profile token synced back to store")
	}

	// Verify --isolated-sessions uses -isolated dir and does NOT link sessions.
	code, stdout, stderr = runApp(t, app, out, errOut, "run", "--isolated-sessions", "work", "status")
	if code != 0 {
		t.Fatalf("run --isolated-sessions failed (%d): %s %s", code, stdout, stderr)
	}
	isoDir := app.Store.IsolatedProfileDir(res.Account.ID)
	if _, err := os.Lstat(filepath.Join(isoDir, "sessions")); !os.IsNotExist(err) {
		t.Fatalf("expected sessions NOT linked in isolated mode")
	}
}

func TestConfigCleanPathAndPTYKeys(t *testing.T) {
	app, _, _, out, errOut := newTestApp(t)
	code, stdout, stderr := runApp(t, app, out, errOut, "config", "live", "--interval", "30")
	if code != 0 || !strings.Contains(stdout, "30s") {
		t.Fatalf("config live failed (%d): %s %s", code, stdout, stderr)
	}
	code, stdout, stderr = runApp(t, app, out, errOut, "path")
	if code != 0 || !strings.Contains(stdout, "codex auth:") {
		t.Fatalf("path failed (%d): %s %s", code, stdout, stderr)
	}

	// Write an orphan file matching acct_ pattern and clean it.
	if err := os.MkdirAll(app.Store.AccountsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(app.Store.AccountsDir, "acct_deadbeef00.json")
	if err := os.WriteFile(orphan, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Save(&registry.Registry{Version: registry.Version, Accounts: []registry.Account{}}); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runApp(t, app, out, errOut, "clean")
	if code != 0 || !strings.Contains(stdout, "acct_deadbeef00.json") {
		t.Fatalf("clean failed (%d): %s %s", code, stdout, stderr)
	}

	// PTY key decoding smoke test.
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Skipf("pty unavailable: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	keys := make(chan keyEvent, 4)
	stop := make(chan struct{})
	go readKeyEvents(tty, keys, stop)
	_, _ = ptmx.Write([]byte("\x1b[B\r"))
	ev1 := <-keys
	ev2 := <-keys
	close(stop)
	if ev1.kind != keyDown || ev2.kind != keyEnter {
		t.Fatalf("unexpected PTY key events: %+v %+v", ev1, ev2)
	}
	_ = backup.Retention
}
