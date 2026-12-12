package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
)

var removedRunEnvKeys = map[string]bool{
	"CODEX_HOME":         true,
	"OPENAI_API_KEY":     true,
	"CODEX_API_KEY":      true,
	"CODEX_ACCESS_TOKEN": true,
}

var sharedCodexProfileLinks = []string{
	"config.toml",
	"AGENTS.md",
	"RTK.md",
	"hooks.json",
	"hooks",
	"prompts",
	"plugins",
	"packages",
	"statusline",
}

var sharedCodexSessionLinks = []string{
	"sessions",
	"archived_sessions",
	"history.jsonl",
	"session_index.jsonl",
}

func (a *App) cmdRun(args []string) int {
	fs := a.newFlagSet("run")
	codexPath := fs.String("codex", "", "codex executable path")
	isolatedSessions := fs.Bool("isolated-sessions", false, "keep sessions isolated per account instead of sharing ~/.codex")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			a.printCommandHelp("run")
			return 0
		}
		return a.usageFor("run", "%v", err)
	}
	if a.JSON {
		return a.usageFor("run", "run cannot be combined with --json")
	}
	if fs.NArg() == 0 && !a.TTY {
		return a.usageFor("run", "run requires an account query")
	}

	reg, err := a.Store.Load()
	if err != nil {
		return a.failCode("registry_error", "Run `codex-auth status` or `codex-auth path` to check storage.", "could not read the account registry")
	}
	if len(reg.Accounts) == 0 {
		return a.failCode("account_not_found", "Run `codex-auth add` or `codex-auth login` first.", "no stored accounts")
	}

	var account *registry.Account
	var passthrough []string
	switch {
	case fs.NArg() == 0:
		selected, err := a.chooseAccountWithUsage(reg.Accounts, reg.Active, "Select an account to run", accountNumbers(reg))
		if errors.Is(err, errCancelled) {
			fmt.Fprintln(a.Err, "cancelled")
			return 1
		}
		if err != nil {
			return a.failCode("selection_failed", "Run `codex-auth list` and pass a query instead.", "could not select an account")
		}
		account = selected
	case fs.Arg(0) == "-":
		if reg.Previous == "" {
			return a.failCode("previous_not_found", "Switch to another account first, then use `codex-auth run -`.", "no previous account")
		}
		account = reg.FindByID(reg.Previous)
		if account == nil {
			return a.failCode("previous_not_found", "Switch to another account first, then use `codex-auth run -`.", "the previous account is no longer stored")
		}
		passthrough = fs.Args()[1:]
	default:
		selected, code := a.resolveOneWithUsage(reg, fs.Arg(0), "Select an account to run")
		if code != 0 {
			return code
		}
		account = selected
		passthrough = fs.Args()[1:]
	}
	if len(passthrough) > 0 && passthrough[0] == "--" {
		passthrough = passthrough[1:]
	}

	binary, err := resolveCodexBinary(*codexPath)
	if err != nil {
		if a.ExecCodex != nil && strings.TrimSpace(*codexPath) == "" && strings.TrimSpace(os.Getenv("CODEX_AUTH_CODEX_PATH")) == "" {
			binary = "codex"
		} else {
			return a.failCode("codex_not_found", "Pass --codex <path> or set CODEX_AUTH_CODEX_PATH.", "codex executable not found in PATH")
		}
	}

	profileDir, code := a.prepareRunProfile(account, *isolatedSessions)
	if code != 0 {
		return code
	}

	env := isolatedRunEnv(os.Environ(), profileDir)
	codexArgs := make([]string, 0, 2+len(passthrough))
	if a.Storage != nil && (a.Storage.Mode == codex.StoreModeKeyring || a.Storage.Mode == codex.StoreModeAuto) {
		codexArgs = append(codexArgs, "-c", `cli_auth_credentials_store="file"`)
	}
	codexArgs = append(codexArgs, passthrough...)

	exitCode, err := a.execRunCodex(binary, codexArgs, env)
	if err != nil {
		return a.failCode("exec_failed", "Check that `codex` is executable.", "could not start codex: %v", err)
	}
	return exitCode
}

func resolveCodexBinary(flagPath string) (string, error) {
	binary := strings.TrimSpace(flagPath)
	if binary == "" {
		binary = strings.TrimSpace(os.Getenv("CODEX_AUTH_CODEX_PATH"))
	}
	if binary == "" {
		return exec.LookPath("codex")
	}
	return exec.LookPath(binary)
}

func (a *App) prepareRunProfile(account *registry.Account, isolatedSessions bool) (string, int) {
	profileDir := a.Store.ProfileDir(account.ID)
	if isolatedSessions {
		profileDir = a.Store.IsolatedProfileDir(account.ID)
	}
	if profileDir == "" {
		return "", a.failCode("registry_error", "Run `codex-auth status` to check storage health.", "invalid account id %q", account.ID)
	}
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		return "", a.failCode("profile_error", "Check permissions for the codex-auth profiles directory.", "could not prepare profile directory %s: %v", profileDir, err)
	}
	if err := os.Chmod(profileDir, 0o700); err != nil {
		return "", a.failCode("profile_error", "Check permissions for the codex-auth profiles directory.", "could not secure profile directory %s: %v", profileDir, err)
	}

	storeRaw, err := a.Store.LoadToken(account.ID)
	if err != nil {
		return "", a.failCode("registry_error", "Run `codex-auth status` to check storage health.", "could not read the stored credential for %s", account.DisplayName())
	}
	storeAF, err := codex.ParseAuthFile(storeRaw)
	if err != nil {
		return "", a.failCode("credential_error", "Remove and re-add the account, or sign in again with `codex-auth login`.", "stored credential for %s is unusable", account.DisplayName())
	}

	tokenPath := filepath.Join(profileDir, "auth.json")
	profRaw, profErr := os.ReadFile(tokenPath)
	effectiveRaw := storeRaw
	effectiveAF := storeAF
	if profErr == nil {
		if profAF, parseErr := codex.ParseAuthFile(profRaw); parseErr == nil && sameRunTokenIdentity(storeAF, profAF) {
			if tokenNewer(profAF, storeAF) {
				effectiveRaw = profRaw
				effectiveAF = profAF
				if saveErr := a.Store.SaveToken(account.ID, profRaw); saveErr != nil {
					a.warn("could not sync refreshed credential back to store: %v", saveErr)
				}
			}
		}
	}

	now := a.now()
	if !effectiveAF.IsAPIKey() {
		if effectiveAF.Expired(now) && !effectiveAF.HasRefreshToken() {
			return "", a.failCode("credential_error", "Sign in again with `codex-auth login`.", "%s has an expired access token and no refresh token", account.DisplayName())
		}
		if !effectiveAF.HasRefreshToken() {
			a.warn("this snapshot has no refresh token; it will stop working when the access token expires")
		}
	}

	if !bytes.Equal(profRaw, effectiveRaw) {
		if err := codex.WriteFileAtomic(tokenPath, effectiveRaw, 0o600); err != nil {
			return "", a.failCode("credential_write_failed", "Check permissions for the codex-auth profiles directory.", "could not write profile credential: %v", err)
		}
	} else if err := os.Chmod(tokenPath, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.warn("could not set permissions on profile credential: %v", err)
	}

	if err := a.ensureProfileInstallationID(account.ID, profileDir); err != nil {
		a.warn("could not set profile installation id: %v", err)
	}

	if srcCodex := a.sourceCodexDir(); srcCodex != "" {
		a.linkProfileUserConfig(profileDir, srcCodex)
		if !isolatedSessions {
			a.linkProfileSharedSessions(profileDir, srcCodex)
		}
	}
	return profileDir, 0
}

func sameRunTokenIdentity(stored, profile *codex.AuthFile) bool {
	if stored == nil || profile == nil {
		return false
	}
	if stored.IsAPIKey() || profile.IsAPIKey() {
		return stored.IsAPIKey() == profile.IsAPIKey() && stored.Fingerprint() == profile.Fingerprint()
	}
	if stored.RefreshToken() != "" && profile.RefreshToken() != "" &&
		stored.RefreshToken() != profile.RefreshToken() {
		return false
	}
	storedSub := stored.Subject()
	profileSub := profile.Subject()
	if storedSub != "" && profileSub != "" && storedSub != profileSub {
		return false
	}
	storedAcc := strings.TrimSpace(stored.AccountID())
	profileAcc := strings.TrimSpace(profile.AccountID())
	if storedAcc != "" && profileAcc != "" && !strings.EqualFold(storedAcc, profileAcc) {
		return false
	}
	if storedSub == "" || profileSub == "" {
		storedEmail := stored.Email()
		profileEmail := profile.Email()
		if storedEmail != "" && profileEmail != "" && !strings.EqualFold(storedEmail, profileEmail) {
			return false
		}
		if storedEmail == "" && profileEmail == "" && stored.Fingerprint() != profile.Fingerprint() {
			return false
		}
	}
	return true
}

func tokenNewer(candidate, baseline *codex.AuthFile) bool {
	candRefresh, candRefOK := candidate.LastRefreshTime()
	baseRefresh, baseRefOK := baseline.LastRefreshTime()
	if candRefOK && baseRefOK && candRefresh.After(baseRefresh) {
		return true
	}
	candExpiry, candOK := candidate.ExpiryTime()
	if !candOK {
		return false
	}
	baseExpiry, baseOK := baseline.ExpiryTime()
	if !baseOK {
		return true
	}
	return candExpiry.After(baseExpiry)
}

func (a *App) ensureProfileInstallationID(accountID, profileDir string) error {
	installPath := filepath.Join(profileDir, codex.InstallationIDFile)
	id, err := a.Store.LoadInstallationID(accountID)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, codex.ErrInvalidInstallationID) {
		return err
	}
	if id == "" {
		if existing, readErr := codex.ReadInstallationID(installPath); readErr == nil && existing != "" {
			owner, ownerErr := a.Store.InstallationOwner(existing)
			if ownerErr == nil && (owner == "" || owner == accountID) {
				id = existing
			}
		}
	}
	if id == "" {
		id, err = codex.NewInstallationID()
		if err != nil {
			return err
		}
	}
	if err := a.Store.SaveInstallationID(accountID, id); err != nil {
		return err
	}
	return codex.WriteInstallationID(installPath, id)
}

func (a *App) sourceCodexDir() string {
	if a.Storage == nil || a.Storage.CodexHome == "" {
		return ""
	}
	return a.Storage.CodexHome
}

func (a *App) linkProfileUserConfig(profileDir, srcCodex string) {
	for _, name := range sharedCodexProfileLinks {
		src := filepath.Join(srcCodex, name)
		dst := filepath.Join(profileDir, name)
		if name == "packages" {
			if _, err := os.Stat(src); err == nil {
				pruneUninitializedPackagesDir(dst)
			}
		}
		if err := linkSharedEntry(dst, src); err != nil {
			a.warn("link %s: %v", name, err)
		}
	}
	// Also symlink *.config.toml profile files if present in ~/.codex.
	if matches, err := filepath.Glob(filepath.Join(srcCodex, "*.config.toml")); err == nil {
		for _, src := range matches {
			name := filepath.Base(src)
			dst := filepath.Join(profileDir, name)
			if err := linkSharedEntry(dst, src); err != nil {
				a.warn("link %s: %v", name, err)
			}
		}
	}
	srcSkills := filepath.Join(srcCodex, "skills")
	dstSkills := filepath.Join(profileDir, "skills")
	if err := syncSkillDirLinks(dstSkills, srcSkills); err != nil {
		a.warn("link skills: %v", err)
	}
}

func (a *App) linkProfileSharedSessions(profileDir, srcCodex string) {
	for _, name := range sharedCodexSessionLinks {
		dst := filepath.Join(profileDir, name)
		if hasNonEmptyLocalEntry(dst) {
			a.warn("profile already has local session data at %s; keeping sessions isolated (pass --isolated-sessions to silence)", dst)
			return
		}
	}
	for _, name := range sharedCodexSessionLinks {
		src := filepath.Join(srcCodex, name)
		dst := filepath.Join(profileDir, name)
		if err := linkSharedEntry(dst, src); err != nil {
			a.warn("link %s: %v", name, err)
		}
	}
}

func hasNonEmptyLocalEntry(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if !info.IsDir() {
		return info.Size() > 0
	}
	entries, err := os.ReadDir(path)
	return err == nil && len(entries) > 0
}

func linkSharedEntry(dst, src string) error {
	absSrc, absErr := filepath.Abs(src)
	if absErr == nil {
		src = absSrc
	}
	srcInfo, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			removeDanglingSymlink(dst)
			return nil
		}
		return err
	}

	if info, lerr := os.Lstat(dst); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(dst)
			if rerr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(dst), target)
				}
				if filepath.Clean(target) == filepath.Clean(src) {
					return nil
				}
			}
			if err := os.Remove(dst); err != nil {
				return err
			}
		} else if !info.IsDir() && info.Size() == 0 {
			if err := os.Remove(dst); err != nil {
				return err
			}
		} else if info.IsDir() {
			entries, derr := os.ReadDir(dst)
			if derr == nil && len(entries) == 0 {
				if err := os.Remove(dst); err != nil {
					return err
				}
			} else {
				return nil
			}
		} else {
			return nil
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.Symlink(src, dst); err != nil {
		if runtime.GOOS == "windows" && !srcInfo.IsDir() {
			raw, rerr := os.ReadFile(src)
			if rerr == nil {
				return codex.WriteFileAtomic(dst, raw, 0o600)
			}
		}
		return err
	}
	return nil
}

func syncSkillDirLinks(dstDir, srcDir string) error {
	srcInfo, err := os.Stat(srcDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			pruneBrokenSkillSymlinks(dstDir, srcDir, nil)
			return nil
		}
		return err
	}
	if !srcInfo.IsDir() {
		return nil
	}

	if info, lerr := os.Lstat(dstDir); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && info.Size() == 0) {
			if err := os.Remove(dstDir); err != nil {
				return err
			}
		} else if !info.IsDir() {
			return nil
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}

	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dstDir, 0o700); err != nil {
		return err
	}

	absSrcDir, err := filepath.Abs(srcDir)
	if err != nil {
		absSrcDir = srcDir
	}
	srcEntries, err := os.ReadDir(absSrcDir)
	if err != nil {
		return err
	}
	expected := make(map[string]string, len(srcEntries))
	for _, entry := range srcEntries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		srcEntry := filepath.Join(absSrcDir, name)
		resolvedInfo, err := os.Stat(srcEntry)
		if err != nil {
			continue
		}
		if !resolvedInfo.IsDir() && !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}
		expected[name] = srcEntry
	}

	pruneBrokenSkillSymlinks(dstDir, absSrcDir, expected)

	for name, target := range expected {
		if err := linkSharedEntry(filepath.Join(dstDir, name), target); err != nil {
			return err
		}
	}
	return nil
}

func pruneBrokenSkillSymlinks(dstDir, srcDir string, expected map[string]string) {
	entries, err := os.ReadDir(dstDir)
	if err != nil {
		return
	}
	cleanSrcPrefix := filepath.Clean(srcDir) + string(filepath.Separator)
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		name := entry.Name()
		dstPath := filepath.Join(dstDir, name)
		if _, statErr := os.Stat(dstPath); statErr != nil {
			_ = os.Remove(dstPath)
			continue
		}
		if expected != nil {
			if _, ok := expected[name]; ok {
				continue
			}
			target, rerr := os.Readlink(dstPath)
			if rerr != nil {
				continue
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(dstDir, target)
			}
			if strings.HasPrefix(filepath.Clean(target), cleanSrcPrefix) {
				_ = os.Remove(dstPath)
			}
		}
	}
}

func removeDanglingSymlink(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return
	}
	if _, statErr := os.Stat(path); statErr != nil {
		_ = os.Remove(path)
	}
}

// pruneUninitializedPackagesDir removes an empty or 0-byte-lock-only packages
// skeleton left by a failed app-server-daemon bootstrap so it can be replaced
// by a symlink to ~/.codex/packages.
func pruneUninitializedPackagesDir(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return
	}
	hasContent := false
	err = filepath.WalkDir(path, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			hasContent = true
			return walkErr
		}
		if p == path {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			hasContent = true
			return filepath.SkipAll
		}
		if !d.IsDir() {
			fi, fiErr := d.Info()
			if fiErr != nil || fi.Size() > 0 {
				hasContent = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	if err == nil && !hasContent {
		_ = os.RemoveAll(path)
	}
}

func isolatedRunEnv(baseEnv []string, profileDir string) []string {
	result := make([]string, 0, len(baseEnv)+2)
	for _, entry := range baseEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if removedRunEnvKeys[strings.ToUpper(key)] {
			continue
		}
		result = append(result, entry)
	}
	return append(result, "CODEX_HOME="+profileDir)
}

func (a *App) execRunCodex(binary string, args []string, env []string) (int, error) {
	if a.ExecCodex != nil {
		return a.ExecCodex(binary, args, env)
	}
	return runCodexProcess(a, binary, args, env)
}

func runCodexSubprocess(a *App, binary string, args []string, env []string) (int, error) {
	cmd := exec.Command(binary, args...)
	cmd.Env = env
	if a.DirectStdio {
		cmd.Stdin = a.StdinFile
		cmd.Stdout = a.StdoutFile
		cmd.Stderr = a.StderrFile
	} else {
		cmd.Stdin = a.In
		cmd.Stdout = a.Out
		cmd.Stderr = a.Err
	}
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}
