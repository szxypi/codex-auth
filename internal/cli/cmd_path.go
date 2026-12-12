package cli

import "fmt"

func (a *App) cmdPath(args []string) int {
	fs := a.newFlagSet("path")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageFor("path", "path takes no arguments")
	}
	payload := map[string]any{
		"registry":          a.Store.Dir,
		"registry_file":     a.Store.Registry,
		"accounts_dir":      a.Store.AccountsDir,
		"profiles_dir":      a.Store.ProfilesDir,
		"encryption_key":    a.Store.Vault.KeyPath,
		"codex_home":        a.Storage.CodexHome,
		"codex_auth_file":   a.Storage.FilePath,
		"codex_config_file": a.Storage.ConfigPath,
		"store_mode":        a.Storage.Mode,
		"keyring_service":   a.Storage.Service,
		"keyring_user":      a.Storage.User,
		"keyring_available": a.Storage.KeyringAvailable(),
	}
	if a.JSON {
		if err := a.emitJSON(payload); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}
	fmt.Fprintf(a.Out, "registry:      %s\n", a.Store.Dir)
	fmt.Fprintf(a.Out, "accounts:      %s\n", a.Store.AccountsDir)
	if a.Store.ProfilesDir != "" {
		fmt.Fprintf(a.Out, "profiles:      %s\n", a.Store.ProfilesDir)
	}
	fmt.Fprintf(a.Out, "encryption:    %s\n", a.Store.Vault.KeyPath)
	fmt.Fprintf(a.Out, "codex home:    %s\n", a.Storage.CodexHome)
	fmt.Fprintf(a.Out, "codex auth:    %s\n", a.Storage.FilePath)
	fmt.Fprintf(a.Out, "codex config:  %s\n", a.Storage.ConfigPath)
	fmt.Fprintf(a.Out, "store mode:    %s\n", valueOr(string(a.Storage.Mode), "file"))
	fmt.Fprintf(a.Out, "keyring:       %s / %s\n", a.Storage.Service, a.Storage.User)
	return 0
}
