package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/oauth"
	"github.com/szxypi/codex-auth/internal/registry"
)

func (a *App) cmdLogin(args []string) int {
	fs := a.newFlagSet("login")
	alias := fs.String("alias", "", "short name used by switch/remove queries")
	noBrowser := fs.Bool("no-browser", false, "only print the authorization URL")
	deviceAuth := fs.Bool("device-auth", false, "use Codex device-code authorization")
	viaCodex := fs.Bool("via-codex", false, "let `codex login` perform the sign-in flow")
	codexPath := fs.String("codex", "", "codex executable for --via-codex or --device-auth")
	withAPIKey := fs.Bool("with-api-key", false, "read an OpenAI API key from stdin")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageFor("login", "login takes no positional arguments")
	}
	if *alias != "" {
		if err := registry.ValidateAlias(*alias); err != nil {
			return a.usageFor("login", "%s", err)
		}
	}
	if *withAPIKey && (*viaCodex || *deviceAuth) {
		return a.usageFor("login", "--with-api-key cannot be combined with --via-codex or --device-auth")
	}

	if *withAPIKey {
		return a.loginWithAPIKey(*alias)
	}
	if *viaCodex || *deviceAuth {
		return a.loginViaCodex(*alias, *codexPath, *deviceAuth)
	}
	return a.loginOAuth(*alias, *noBrowser)
}

func (a *App) loginWithAPIKey(alias string) int {
	keyRaw, err := io.ReadAll(io.LimitReader(a.In, 4096))
	if err != nil {
		return a.failCode("input_error", "Pipe the key via stdin: printenv OPENAI_API_KEY | codex-auth login --with-api-key", "could not read API key from stdin")
	}
	raw, err := codex.NewAPIKeyAuthJSON(string(keyRaw))
	if err != nil {
		return a.usageFor("login", "%s", err)
	}
	a.saveLiveAccount()
	claimLive := a.retainLiveInstallationID()
	result, err := a.Store.Upsert(raw, alias, true)
	if err != nil {
		return a.registryFailure(err, "could not save the API key account")
	}
	report := a.Storage.Write(raw)
	if !report.OK() {
		if errors.Is(report.Error(), codex.ErrBackup) {
			return a.failCode("backup_error", fmt.Sprintf("The account is saved; fix backup permissions and run `codex-auth switch %s`.", result.Account.ID), "could not back up the current codex credential")
		}
		return a.errorDoc(1, ErrorDoc{
			Code:    "state_uncertain",
			Message: "the account was saved, but the codex credential could not be written",
			Hint:    fmt.Sprintf("Run `codex-auth switch %s` after fixing credential storage.", result.Account.ID),
		})
	}
	var warnings []string
	if err := report.Error(); err != nil {
		warnings = append(warnings, err.Error())
	}
	if err := a.ensureLiveInstallationID(result.Account.ID, claimLive); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not set the installation id: %v", err))
	}
	return a.finishLogin(result, report, warnings)
}

func (a *App) loginOAuth(alias string, noBrowser bool) int {
	state, err := oauth.NewState()
	if err != nil {
		return a.failCode("oauth_error", "Retry the login flow.", "could not start the OAuth flow")
	}
	verifier, err := oauth.NewVerifier()
	if err != nil {
		return a.failCode("oauth_error", "Retry the login flow.", "could not start the OAuth flow")
	}

	callbackSrv, srvErr := oauth.StartCallbackServer(oauth.CallbackAddr, state)
	redirectURI := oauth.DefaultCallback
	if callbackSrv != nil {
		defer callbackSrv.Close()
		redirectURI = callbackSrv.RedirectURI()
	}

	authURL := oauth.AuthURL(state, verifier, redirectURI)
	prompt := a.promptWriter()
	fmt.Fprintln(prompt, "Open this URL in a browser and sign in with ChatGPT:")
	fmt.Fprintln(prompt)
	fmt.Fprintln(prompt, authURL)
	fmt.Fprintln(prompt)
	if !noBrowser {
		if err := openBrowser(authURL); err != nil {
			fmt.Fprintln(prompt, "Could not open a browser automatically; open the URL manually.")
		}
	}

	var code string
	if callbackSrv != nil && srvErr == nil {
		fmt.Fprintf(prompt, "Waiting for callback on %s...\n", redirectURI)
		fmt.Fprintln(prompt, "If signing in from another browser/machine, paste the callback URL or code and press Enter:")
		type lineResult struct {
			line string
			err  error
		}
		lineCh := make(chan lineResult, 1)
		go func() {
			line, err := a.readLine("")
			lineCh <- lineResult{line: line, err: err}
		}()

		select {
		case res := <-callbackSrv.Results:
			if res.Err != nil {
				return a.failCode("oauth_error", "Retry `codex-auth login`.", "%s", res.Err)
			}
			code = res.Code
		case lr := <-lineCh:
			if lr.err != nil {
				// Stdin closed (e.g. non-interactive), wait up to 5 minutes for local callback.
				select {
				case res := <-callbackSrv.Results:
					if res.Err != nil {
						return a.failCode("oauth_error", "Retry `codex-auth login`.", "%s", res.Err)
					}
					code = res.Code
				case <-time.After(5 * time.Minute):
					return a.failCode("oauth_error", "Retry `codex-auth login` or use `--device-auth`.", "timed out waiting for OAuth callback")
				}
			} else {
				normalized, nErr := oauth.NormalizeCode(lr.line, state)
				if nErr != nil {
					return a.failCode("oauth_error", "Paste the full callback URL or authorization code.", "%s", nErr)
				}
				code = normalized
			}
		}
	} else {
		if srvErr != nil {
			a.warn("could not bind %s (%v); falling back to manual code entry", oauth.CallbackAddr, srvErr)
		}
		input, err := a.readLine("Paste the callback URL or authorization code: ")
		if err != nil {
			return a.failCode("input_error", "Try again with `--device-auth` or paste the callback URL.", "could not read the authorization code")
		}
		normalized, err := oauth.NormalizeCode(input, state)
		if err != nil {
			return a.failCode("oauth_error", "Copy the full callback URL after approving access and try again.", "%s", err)
		}
		code = normalized
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	response, err := oauth.Exchange(ctx, code, verifier, redirectURI)
	if err != nil {
		return a.failCode("oauth_error", "Check your network connection and try again.", "could not exchange the authorization code: %v", err)
	}

	authFile := oauth.AuthFileFromResponse(response, a.now())
	var warnings []string
	if authFile.RefreshToken() == "" {
		if old := a.existingRefreshToken(authFile); old != "" {
			authFile.Tokens.RefreshToken = old
			warnings = append(warnings, "OpenAI did not issue a new refresh token; reused the stored one")
		}
	}
	if authFile.RefreshToken() == "" {
		return a.failCode("oauth_error", "Re-run login and approve offline access.", "OpenAI did not return a refresh token")
	}

	raw, err := oauth.MarshalAuthFile(authFile)
	if err != nil {
		return a.failCode("oauth_error", "Try signing in again.", "could not prepare the credential document")
	}

	a.saveLiveAccount()
	claimLive := a.retainLiveInstallationID()
	result, err := a.Store.Upsert(raw, alias, true)
	if err != nil {
		return a.registryFailure(err, "could not save the logged-in account")
	}
	report := a.Storage.Write(raw)
	if !report.OK() {
		if errors.Is(report.Error(), codex.ErrBackup) {
			return a.failCode("backup_error", fmt.Sprintf("The account is saved; fix backup permissions and run `codex-auth switch %s`.", result.Account.ID), "could not back up the current codex credential")
		}
		return a.errorDoc(1, ErrorDoc{
			Code:    "state_uncertain",
			Message: "the account was saved, but the codex credential could not be written",
			Hint:    fmt.Sprintf("Run `codex-auth switch %s` after fixing credential storage.", result.Account.ID),
		})
	}
	if err := report.Error(); err != nil {
		warnings = append(warnings, err.Error())
	}
	if result.Account.Email == "" {
		warnings = append(warnings, "the token claims did not include an email address")
	}
	if err := a.ensureLiveInstallationID(result.Account.ID, claimLive); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not set the installation id: %v", err))
	}
	return a.finishLogin(result, report, warnings)
}

func (a *App) loginViaCodex(alias, codexPath string, deviceAuth bool) int {
	if !a.TTY {
		return a.usageFor("login", "--via-codex and --device-auth require an interactive terminal")
	}
	a.saveLiveAccount()

	binary, err := resolveCodexBinary(codexPath)
	if err != nil {
		return a.failCode("codex_not_found", "Pass --codex <path> or set CODEX_AUTH_CODEX_PATH.", "codex executable not found in PATH")
	}
	if a.StdinFile == nil || a.StdoutFile == nil || a.StderrFile == nil {
		return a.usageFor("login", "interactive terminal unavailable")
	}

	// Create the isolated CODEX_HOME under Store.Dir (not /tmp) so Codex does not
	// warn about helper binaries inside system temp directories.
	if err := os.MkdirAll(a.Store.Dir, 0o700); err != nil {
		return a.failCode("credential_error", "Check permissions for the codex-auth config directory.", "could not create login state directory")
	}
	tmpHome, err := os.MkdirTemp(a.Store.Dir, ".login-*")
	if err != nil {
		return a.failCode("credential_error", "Check that the codex-auth directory is writable.", "could not create an isolated login directory")
	}
	defer os.RemoveAll(tmpHome)
	if err := os.Chmod(tmpHome, 0o700); err != nil {
		return a.failCode("credential_error", "Check directory permissions.", "could not secure isolated login directory")
	}
	if err := codex.EnsureIsolatedConfig(tmpHome); err != nil {
		return a.failCode("credential_error", "Check directory permissions.", "could not initialize isolated config.toml")
	}

	args := []string{"login"}
	if deviceAuth {
		args = append(args, "--device-auth")
	}
	command := exec.Command(binary, args...)
	command.Dir = tmpHome
	command.Env = isolatedCodexLoginEnv(tmpHome)
	command.Stdin = a.StdinFile
	command.Stdout = a.StdoutFile
	command.Stderr = a.StderrFile
	fmt.Fprintln(a.promptWriter(), "Starting codex login in an isolated directory. Your active account will not change unless sign-in succeeds.")
	runErr := command.Run()

	tokenPath := filepath.Join(tmpHome, "auth.json")
	raw, err := os.ReadFile(tokenPath)
	if errors.Is(err, os.ErrNotExist) {
		return a.failCode("credential_not_found", "Your previous active account was not changed. Run `codex-auth list` to verify it.", "codex did not leave an auth.json in the isolated login directory")
	}
	if err != nil {
		return a.failCode("credential_error", "Your previous active account was not changed.", "could not read the isolated codex credential")
	}
	af, err := codex.ParseAuthFile(raw)
	if err != nil {
		return a.failCode("credential_error", "Your previous active account was not changed. Sign in again with codex.", "the isolated codex credential is invalid")
	}

	claimLive := a.retainLiveInstallationID()
	result, err := a.Store.Upsert(raw, alias, true)
	if err != nil {
		return a.registryFailure(err, "could not save the new account")
	}
	report := a.Storage.Write(raw)
	if !report.OK() {
		if errors.Is(report.Error(), codex.ErrBackup) {
			return a.failCode("backup_error", fmt.Sprintf("The account is saved; fix backup permissions and run `codex-auth switch %s`.", result.Account.ID), "could not back up the current codex credential")
		}
		return a.errorDoc(1, ErrorDoc{
			Code:    "state_uncertain",
			Message: "the account was saved, but the codex credential could not be written",
			Hint:    fmt.Sprintf("Run `codex-auth switch %s` after fixing credential storage.", result.Account.ID),
		})
	}
	var warnings []string
	if err := report.Error(); err != nil {
		warnings = append(warnings, err.Error())
	}
	if runErr != nil {
		warnings = append(warnings, "codex exited with an error; imported the credential it left behind")
	}
	if !af.IsAPIKey() && !af.HasRefreshToken() {
		warnings = append(warnings, "the new snapshot has no refresh token; it will stop working when the access token expires")
	}
	if err := a.ensureLiveInstallationID(result.Account.ID, claimLive); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not set the installation id: %v", err))
	}
	return a.finishLogin(result, report, warnings)
}

func isolatedCodexLoginEnv(codexHome string) []string {
	result := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if removedRunEnvKeys[strings.ToUpper(key)] {
			continue
		}
		result = append(result, entry)
	}
	return append(result, "CODEX_HOME="+codexHome)
}

func (a *App) saveLiveAccount() {
	if read, err := a.Storage.Read(); err == nil {
		if result, err := a.Store.Upsert(read.Raw, "", true); err == nil {
			if a.TTY && !a.JSON {
				fmt.Fprintf(a.promptWriter(), "Saved current account %s.\n", result.Account.DisplayName())
			}
		}
	}
}

func (a *App) existingRefreshToken(af codex.AuthFile) string {
	sub := af.Subject()
	accID := af.AccountID()
	if sub == "" {
		return ""
	}
	reg, err := a.Store.Load()
	if err != nil {
		return ""
	}
	for i := range reg.Accounts {
		if reg.Accounts[i].Subject != sub || !reg.Accounts[i].SameScope(af.EffectiveAuthMode(), accID) {
			continue
		}
		raw, err := a.Store.LoadToken(reg.Accounts[i].ID)
		if err != nil {
			return ""
		}
		old, err := codex.ParseAuthFile(raw)
		if err != nil {
			return ""
		}
		return old.RefreshToken()
	}
	return ""
}

func (a *App) finishLogin(result registry.UpsertResult, report codex.WriteReport, warnings []string) int {
	if a.JSON {
		for _, warning := range warnings {
			a.warn("%s", warning)
		}
		payload := map[string]any{
			"created": result.Created,
			"account": result.Account,
			"written": report.Written,
		}
		if err := a.emitJSON(payload); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}
	verb := "Updated"
	if result.Created {
		verb = "Added"
	}
	fmt.Fprintf(a.Out, "%s account %s [%s].\n", verb, result.Account.DisplayName(), result.Account.ID)
	if len(report.Written) > 0 {
		fmt.Fprintf(a.Out, "Wrote %s.\n", strings.Join(sourceNames(report.Written), " and "))
	}
	for _, warning := range warnings {
		fmt.Fprintf(a.Err, "warning: %s\n", warning)
	}
	fmt.Fprintln(a.Out, "Restart running codex sessions for the new account to take effect.")
	return 0
}

func sourceNames(sources []codex.Source) []string {
	names := make([]string, 0, len(sources))
	for _, source := range sources {
		if source == codex.SourceKeyring {
			names = append(names, "OS keyring")
		} else {
			names = append(names, "auth.json")
		}
	}
	return names
}

func isYes(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "y" || value == "yes"
}
