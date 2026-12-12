package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
)

func (a *App) cmdStatus(args []string) int {
	fs := a.newFlagSet("status")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageFor("status", "status takes no arguments")
	}

	reg, err := a.Store.Load()
	if err != nil {
		return a.failCode("registry_error", "Run `codex-auth status` or `codex-auth path` to check storage.", "could not read the account registry")
	}

	var currentRaw []byte
	var current *codex.AuthFile
	var currentSource codex.Source
	read, readErr := a.Storage.Read()
	if readErr == nil {
		currentRaw = read.Raw
		currentSource = read.Source
		current, _ = codex.ParseAuthFile(currentRaw)
	} else if !errors.Is(readErr, codex.ErrNoCredentials) {
		a.warn("%v", readErr)
	}

	var matched = (*accountView)(nil)
	if current != nil {
		if account, err := reg.Match(currentRaw); err != nil {
			a.warn("could not match the live account: %v", err)
		} else if account != nil {
			matched = &accountView{ID: account.ID, Name: account.DisplayName()}
		}
	}

	keyringRaw, fileRaw, keyringErr, fileErr := a.Storage.ReadBoth()
	mirror := mirrorState(keyringRaw, fileRaw, keyringErr, fileErr, a.Storage.Mode)
	running := runningCodexCount()

	now := a.now()
	var expiryAt time.Time
	var hasExpiry bool
	var expiryText string
	if current != nil {
		if expiry, ok := current.ExpiryTime(); ok {
			expiryAt = expiry
			hasExpiry = true
			expiryText = fmt.Sprintf("%s (%s)", expiry.Format("2006-01-02 15:04 MST"), humanUntil(expiry, now))
		}
	}

	if a.JSON {
		payload := map[string]any{
			"registry":          a.Store.Dir,
			"registry_file":     a.Store.Registry,
			"accounts_dir":      a.Store.AccountsDir,
			"codex_home":        a.Storage.CodexHome,
			"token_file":        a.Storage.FilePath,
			"store_mode":        a.Storage.Mode,
			"keyring_service":   a.Storage.Service,
			"keyring_user":      a.Storage.User,
			"keyring_available": a.Storage.KeyringAvailable(),
			"mirror":            mirror,
			"running_codex":     running,
			"stored_accounts":   len(reg.Accounts),
		}
		if current != nil {
			plan := codex.FormatPlanLabel(current.PlanType())
			if current.IsAPIKey() {
				plan = "API Key"
			}
			row := map[string]any{
				"email":       current.Email(),
				"source":      string(currentSource),
				"auth_method": current.EffectiveAuthMode(),
				"plan":        plan,
				"account_id":  current.AccountID(),
				"org_name":    current.OrgTitle(),
				"has_refresh": current.HasRefreshToken(),
				"stored":      matched != nil,
			}
			if hasExpiry {
				row["expires_at"] = expiryAt.Format(time.RFC3339Nano)
				row["expires_in"] = humanUntil(expiryAt, now)
				row["expired"] = !expiryAt.After(now)
			} else {
				row["expires_at"] = nil
			}
			if matched != nil {
				row["stored_account_id"] = matched.ID
			}
			payload["current"] = row
		} else {
			payload["current"] = nil
		}
		if err := a.emitJSON(payload); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}

	fmt.Fprintf(a.Out, "Registry:   %s\n", a.Store.Dir)
	fmt.Fprintf(a.Out, "Codex home: %s\n", a.Storage.CodexHome)
	fmt.Fprintf(a.Out, "Auth file:  %s\n", a.Storage.FilePath)
	fmt.Fprintf(a.Out, "Store mode: %s\n", valueOr(string(a.Storage.Mode), string(codex.StoreModeFile)))
	keyringState := a.green("available")
	if !a.Storage.KeyringAvailable() {
		keyringState = a.yellow("unavailable")
	}
	fmt.Fprintf(a.Out, "Keyring:    %s / %s (%s)\n", a.Storage.Service, a.Storage.User, keyringState)
	fmt.Fprintln(a.Out)

	if current == nil {
		fmt.Fprintf(a.Out, "Current:    %s\n", a.yellow("not signed in"))
	} else {
		name := current.Email()
		if name == "" && current.IsAPIKey() {
			name = "API Key " + current.KeyPreview()
		}
		if name == "" {
			name = "(unknown account)"
		}
		fmt.Fprintf(a.Out, "Current:    %s (%s)\n", name, currentSource)
		fmt.Fprintf(a.Out, "Method:     %s\n", valueOr(current.EffectiveAuthMode(), "-"))
		if plan := codex.FormatPlanLabel(current.PlanType()); plan != "" {
			fmt.Fprintf(a.Out, "Plan:       %s\n", plan)
		}
		if org := current.OrgTitle(); org != "" {
			fmt.Fprintf(a.Out, "Workspace:  %s\n", org)
		}
		if accID := current.AccountID(); accID != "" {
			fmt.Fprintf(a.Out, "Account ID: %s\n", accID)
		}
		if expiryText != "" {
			fmt.Fprintf(a.Out, "Expires:    %s\n", expiryText)
		}
		if !current.IsAPIKey() {
			fmt.Fprintf(a.Out, "Refresh:    %s\n", yesNo(current.HasRefreshToken()))
		}
		if matched != nil {
			fmt.Fprintf(a.Out, "Stored as:  %s\n", matched.Name)
		} else {
			fmt.Fprintf(a.Out, "Stored as:  %s\n", a.yellow("not stored (run \"codex-auth add\")"))
		}
	}
	fmt.Fprintf(a.Out, "Store sync: %s\n", mirror)
	switch {
	case running > 0:
		fmt.Fprintf(a.Out, "codex:      %d process(es) running; restart after switching\n", running)
	case running == 0:
		fmt.Fprintln(a.Out, "codex:      not running")
	default:
		fmt.Fprintln(a.Out, "codex:      running state unknown on this platform")
	}
	fmt.Fprintf(a.Out, "Accounts:   %d stored\n", len(reg.Accounts))
	return 0
}

type accountView struct {
	ID   string
	Name string
}

func mirrorState(keyringRaw, fileRaw []byte, keyringErr, fileErr error, mode codex.StoreMode) string {
	keyringToken, keyringOK := parseStoredToken(keyringRaw, keyringErr)
	fileToken, fileOK := parseStoredToken(fileRaw, fileErr)
	if mode == codex.StoreModeFile || mode == "" {
		if fileOK {
			return "file store active"
		}
		return "no credentials"
	}
	switch {
	case keyringOK && fileOK:
		if keyringToken.Fingerprint() == fileToken.Fingerprint() &&
			strings.TrimSpace(keyringToken.AccountID()) == strings.TrimSpace(fileToken.AccountID()) {
			return "in sync"
		}
		return "keyring and file contain different credentials (run switch again)"
	case keyringOK:
		return "keyring only (file missing)"
	case fileOK:
		return "file only (keyring unavailable or empty)"
	default:
		return "no credentials"
	}
}

func parseStoredToken(raw []byte, err error) (*codex.AuthFile, bool) {
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	token, parseErr := codex.ParseAuthFile(raw)
	if parseErr != nil {
		return nil, false
	}
	return token, true
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}
