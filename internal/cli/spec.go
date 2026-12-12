package cli

type OptionSpec struct {
	Flag        string
	Description string
}

type CommandSpec struct {
	Name        string
	Aliases     []string
	Group       string
	Synopsis    string
	Summary     string
	Usage       []string
	Description string
	Options     []OptionSpec
	Examples    []string
	Notes       []string
}

var commandSpecs = []CommandSpec{
	{
		Name:     "list",
		Aliases:  []string{"ls"},
		Group:    "Account management",
		Synopsis: "list, ls",
		Summary:  "List stored accounts and the live codex account",
		Usage:    []string{"codex-auth list [--all] [--active] [--no-sync] [--no-usage] [--live]"},
		Description: "List stored accounts. The live Codex credential is marked with *.\n" +
			"The active account snapshot is refreshed automatically when Codex has rotated\n" +
			"its tokens; pass --no-sync to keep this command read-only. Plan and 5-hour/\n" +
			"weekly quota are fetched when available; --no-usage skips that lookup.\n" +
			"--all displays all rate-limit groups across all stored accounts.\n" +
			"--live opens a refreshing interactive view.",
		Options: []OptionSpec{
			{Flag: "--all", Description: "Show all rate-limit groups across all stored accounts"},
			{Flag: "--active", Description: "Only show the active account"},
			{Flag: "--no-sync", Description: "Do not update the stored snapshot of the live account"},
			{Flag: "--no-usage", Description: "Do not fetch plan and quota data"},
			{Flag: "--live", Description: "Interactive live view"},
		},
		Examples: []string{"codex-auth list", "codex-auth list --all", "codex-auth list --active", "codex-auth list --no-usage", "codex-auth list --live"},
	},
	{
		Name:     "add",
		Group:    "Account management",
		Synopsis: "add",
		Summary:  "Save the account currently signed in to codex",
		Usage:    []string{"codex-auth add [--alias <alias>] [--with-api-key]"},
		Description: "Save the account currently signed in to Codex CLI. This does not change the\n" +
			"active account or contact OpenAI. Pass --with-api-key to read an OPENAI_API_KEY\n" +
			"from stdin and store it as an API key account without changing the live credential.",
		Options: []OptionSpec{
			{Flag: "--alias <alias>", Description: "Short name used by switch/remove queries"},
			{Flag: "--with-api-key", Description: "Read an OpenAI API key from stdin and store it"},
		},
	},
	{
		Name:     "login",
		Group:    "Account management",
		Synopsis: "login",
		Summary:  "Add an account through ChatGPT OAuth or API key",
		Usage: []string{
			"codex-auth login [--alias <alias>] [--no-browser]",
			"                 [--device-auth] [--via-codex] [--codex <path>] [--with-api-key]",
		},
		Description: "Add an account through OpenAI ChatGPT OAuth. The default flow starts a local\n" +
			"callback listener on 127.0.0.1:1455, opens a browser when possible, and also\n" +
			"accepts a pasted callback URL or authorization code. Use --device-auth on remote\n" +
			"or headless machines, --via-codex to run `codex login` in an isolated CODEX_HOME,\n" +
			"or --with-api-key to read an OpenAI API key from stdin.",
		Options: []OptionSpec{
			{Flag: "--alias <alias>", Description: "Short name used by switch/remove queries"},
			{Flag: "--no-browser", Description: "Only print the authorization URL"},
			{Flag: "--device-auth", Description: "Use Codex device-code authorization in an isolated CODEX_HOME"},
			{Flag: "--via-codex", Description: "Run `codex login` in an isolated CODEX_HOME; import only on success"},
			{Flag: "--codex <path>", Description: "codex executable for --via-codex or --device-auth (default: search PATH)"},
			{Flag: "--with-api-key", Description: "Read an OpenAI API key from stdin and activate it"},
		},
		Examples: []string{
			"codex-auth login --alias personal",
			"codex-auth login --device-auth --alias work",
			"codex-auth login --via-codex --alias team",
			"printenv OPENAI_API_KEY | codex-auth login --with-api-key --alias api",
		},
	},
	{
		Name:     "switch",
		Aliases:  []string{"use"},
		Group:    "Account management",
		Synopsis: "switch, use [query]",
		Summary:  "Switch the active codex account",
		Usage:    []string{"codex-auth switch [<query>|-] [--live]"},
		Description: "Switch the active Codex credential. Without a query, an interactive picker is\n" +
			"shown. Queries accept a row number from \"codex-auth list\", an alias, a\n" +
			"workspace/account ID, an email, an org/email substring, or an ID prefix.\n" +
			"--live opens a refreshing view and switches on Enter.",
		Options: []OptionSpec{
			{Flag: "--live", Description: "Interactive live view; select and press Enter to switch"},
		},
		Examples: []string{
			"codex-auth switch work",
			"codex-auth switch 2",
			"codex-auth switch -",
			"codex-auth switch --live",
		},
		Notes: []string{
			"Restart running codex sessions after switching; an already-running codex process",
			"may keep the previous credential in memory.",
		},
	},
	{
		Name:     "rotate",
		Group:    "Account management",
		Synopsis: "rotate",
		Summary:  "Automatically switch to an account with available quota",
		Usage:    []string{"codex-auth rotate [--force]"},
		Description: "Check 5-hour and weekly quota across stored ChatGPT accounts and automatically\n" +
			"switch to the healthiest account with remaining quota when the active account is\n" +
			"exhausted. Use --force to switch even if the active account is not exhausted.",
		Options: []OptionSpec{
			{Flag: "--force", Description: "Rotate even if the active account still has remaining quota"},
		},
		Examples: []string{
			"codex-auth rotate",
			"codex-auth rotate --force",
		},
		Notes: []string{
			"Restart running codex sessions after rotating.",
		},
	},
	{
		Name:     "run",
		Group:    "Account management",
		Synopsis: "run <query> [codex-args...]",
		Summary:  "Run codex in an isolated profile for a stored account",
		Usage:    []string{"codex-auth run [--codex <path>] [--isolated-sessions] [<query>|-] [--] [<codex-args>...]"},
		Description: "Launch codex with a per-account CODEX_HOME profile so multiple accounts can\n" +
			"run concurrently without overwriting the active account. Flags before the\n" +
			"account query apply to codex-auth; all arguments after the account query are\n" +
			"passed straight through to codex.\n" +
			"auth.json, installation_id, SQLite state DBs, and logs remain per-account, while\n" +
			"config.toml, AGENTS.md, hooks, prompts, plugins, skills, statusline, and session\n" +
			"history are shared from ~/.codex. Pass --isolated-sessions to isolate sessions too.",
		Options: []OptionSpec{
			{Flag: "--codex <path>", Description: "codex executable path (default: CODEX_AUTH_CODEX_PATH or search PATH)"},
			{Flag: "--isolated-sessions", Description: "Keep sessions and history isolated per account"},
		},
		Examples: []string{
			"codex-auth run work",
			"codex-auth run work exec \"check git status\"",
			"codex-auth run work resume --last",
			"codex-auth run --isolated-sessions work",
			"codex-auth run -",
		},
	},
	{
		Name:     "remove",
		Aliases:  []string{"rm"},
		Group:    "Account management",
		Synopsis: "remove, rm [query]",
		Summary:  "Remove stored accounts",
		Usage:    []string{"codex-auth remove [<query>...] [--all] [--logout] [--yes] [--live]"},
		Description: "Remove stored account snapshots. Removing an account does not sign codex out\n" +
			"unless --logout is passed. With no query, an interactive prompt is shown.\n" +
			"--live opens a checkbox view and removes checked accounts on Enter.",
		Options: []OptionSpec{
			{Flag: "--all", Description: "Remove every stored account"},
			{Flag: "--logout", Description: "Also delete the live codex credential when removing the active account"},
			{Flag: "--yes", Description: "Skip the confirmation prompt"},
			{Flag: "--live", Description: "Interactive live view; Space toggles and Enter removes"},
		},
		Examples: []string{"codex-auth remove work", "codex-auth remove --all --yes", "codex-auth remove --live"},
	},
	{
		Name:     "alias",
		Group:    "Account management",
		Synopsis: "alias set|clear",
		Summary:  "Manage account aliases",
		Usage: []string{
			"codex-auth alias set <query> <alias>",
			"codex-auth alias clear <query>",
			"codex-auth alias list",
		},
		Description: "Aliases are short, whitespace-free names used by switch, run, and remove.",
		Examples:    []string{"codex-auth alias set 2 work", "codex-auth alias clear work"},
	},
	{
		Name:        "current",
		Group:       "Account management",
		Synopsis:    "current",
		Summary:     "Print the live codex account",
		Usage:       []string{"codex-auth current"},
		Description: "Print the account currently stored in Codex CLI's credential store.",
	},
	{
		Name:     "status",
		Group:    "Account management",
		Synopsis: "status",
		Summary:  "Show credential storage health",
		Usage:    []string{"codex-auth status"},
		Description: "Show the live Codex account, token expiry, registry paths, storage mode,\n" +
			"and whether codex processes are currently running.",
	},
	{
		Name:     "usage",
		Group:    "Account management",
		Synopsis: "usage [query] [--all]",
		Summary:  "Show Codex rate-limit groups",
		Usage: []string{
			"codex-auth usage [<query>]",
			"codex-auth usage --all",
		},
		Description: "Show Codex rate-limit groups (Codex primary/weekly, Code Review, and any\n" +
			"additional metered features). --all compares every stored account; a query\n" +
			"selects one account.",
		Options:  []OptionSpec{{Flag: "--all", Description: "Show every stored account"}},
		Examples: []string{"codex-auth usage", "codex-auth usage work", "codex-auth usage --all", "codex-auth usage --json"},
	},
	{
		Name:     "import",
		Group:    "Import and export",
		Synopsis: "import <path> | --purge",
		Summary:  "Import auth.json or rebuild the registry",
		Usage: []string{
			"codex-auth import <file-or-directory> [--alias <alias>] [--activate]",
			"codex-auth import --purge",
		},
		Description: "Import one Codex auth.json file or every .json file in a directory.\n" +
			"--purge rebuilds registry.json from accounts/*.json snapshots.",
		Options: []OptionSpec{
			{Flag: "--alias <alias>", Description: "Alias for a single imported file"},
			{Flag: "--activate", Description: "Activate a single imported file after saving"},
			{Flag: "--purge", Description: "Rebuild registry.json from stored snapshots"},
		},
	},
	{
		Name:     "export",
		Group:    "Import and export",
		Synopsis: "export [--dir <dir>]",
		Summary:  "Export stored credential JSON files",
		Usage:    []string{"codex-auth export [--dir <dir>] [<query>...]"},
		Description: "Decrypt and write stored auth.json files to a directory (default: current\n" +
			"directory) with 0600 permissions. Treat exported files as secrets.",
		Options: []OptionSpec{
			{Flag: "--dir <dir>", Description: "Destination directory (default \".\")"},
		},
	},
	{
		Name:        "path",
		Aliases:     []string{"paths"},
		Group:       "Other",
		Synopsis:    "path, paths",
		Summary:     "Print storage paths",
		Usage:       []string{"codex-auth path"},
		Description: "Print registry, snapshot, profile, encryption key, and Codex auth paths.",
	},
	{
		Name:     "clean",
		Group:    "Other",
		Synopsis: "clean [--dry-run]",
		Summary:  "Prune managed backups and orphan snapshots",
		Usage:    []string{"codex-auth clean [--dry-run]"},
		Description: "Prune managed backups beyond retention and remove orphan snapshot/profile\n" +
			"files not referenced by registry.json.",
		Options: []OptionSpec{
			{Flag: "--dry-run", Description: "Show what would be removed without deleting files"},
		},
	},
	{
		Name:        "config",
		Group:       "Other",
		Synopsis:    "config live [--interval <seconds>]",
		Summary:     "Show or set live refresh settings",
		Usage:       []string{"codex-auth config live [--interval <seconds>]"},
		Description: "Show or set the live-view refresh interval (5-3600 seconds, default 60).",
		Options: []OptionSpec{
			{Flag: "--interval <seconds>", Description: "Refresh interval in seconds (5-3600)"},
		},
	},
	{
		Name:        "version",
		Group:       "Other",
		Synopsis:    "version",
		Summary:     "Print the version",
		Usage:       []string{"codex-auth version"},
		Description: "Print the codex-auth version.",
	},
	{
		Name:        "help",
		Group:       "Other",
		Synopsis:    "help [command]",
		Summary:     "Show help",
		Usage:       []string{"codex-auth help [command]"},
		Description: "Show top-level help or detailed help for one command.",
	},
}

const helpFooter = `Codex CLI stores its active credential in $CODEX_HOME/auth.json (default
~/.codex/auth.json) or in the OS keyring when cli_auth_credentials_store is
"keyring" or "auto". codex-auth stores encrypted account snapshots under
~/.config/codex-auth/ and writes the selected account back to Codex.
Restart running codex sessions after switching.
`

func canonicalCommand(name string) string {
	for _, spec := range commandSpecs {
		if spec.Name == name {
			return spec.Name
		}
		for _, alias := range spec.Aliases {
			if alias == name {
				return spec.Name
			}
		}
	}
	return name
}

func specForName(name string) *CommandSpec {
	canonical := canonicalCommand(name)
	for i := range commandSpecs {
		if commandSpecs[i].Name == canonical {
			return &commandSpecs[i]
		}
	}
	return nil
}
