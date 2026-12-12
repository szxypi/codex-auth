package cli

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
)

func (a *App) cmdList(args []string) int {
	fs := a.newFlagSet("list")
	all := fs.Bool("all", false, "show all quota groups across all stored accounts")
	activeOnly := fs.Bool("active", false, "only show the active account")
	noSync := fs.Bool("no-sync", false, "do not refresh the stored snapshot of the live account")
	noUsage := fs.Bool("no-usage", false, "do not look up plan and quota")
	live := fs.Bool("live", false, "interactive live view")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageFor("list", "list takes no arguments")
	}
	if *live {
		if *activeOnly {
			return a.usageFor("list", "list --live cannot be combined with --active")
		}
		if *all {
			return a.usageFor("list", "list --live cannot be combined with --all")
		}
		return a.runLive(liveModeList, false)
	}
	if *all {
		if *activeOnly {
			return a.usageFor("list", "list --all cannot be combined with --active")
		}
		if *noUsage {
			return a.usageFor("list", "list --all cannot be combined with --no-usage")
		}
		return a.cmdUsageAll()
	}

	reg, err := a.Store.Load()
	if err != nil {
		return a.failCode("registry_error", "Run `codex-auth status` or `codex-auth path` to check storage.", "could not read the account registry")
	}

	var currentRaw []byte
	var currentSource codex.Source
	var current *codex.AuthFile
	read, readErr := a.Storage.Read()
	if readErr == nil {
		currentRaw = read.Raw
		currentSource = read.Source
		current, _ = codex.ParseAuthFile(currentRaw)
	} else if !errors.Is(readErr, codex.ErrNoCredentials) {
		a.warn("%v", readErr)
	}

	var matched *registry.Account
	if current != nil {
		matched, _ = reg.Match(currentRaw)
		if matched != nil && !*noSync {
			if matched.Fingerprint != current.Fingerprint() ||
				(current.Email() != "" && matched.Email != current.Email()) ||
				matched.AccountID != current.AccountID() ||
				(current.PlanType() != "" && matched.PlanType != current.PlanType()) ||
				(current.OrgTitle() != "" && matched.OrgName != current.OrgTitle()) {
				if _, err := a.Store.Upsert(currentRaw, "", false); err != nil {
					a.warn("could not refresh the stored snapshot of the live account: %v", err)
				} else if reloaded, err := a.Store.Load(); err != nil {
					a.warn("could not reload registry: %v", err)
				} else {
					reg = reloaded
					matched, _ = reg.Match(currentRaw)
				}
			}
		}
	}

	now := a.now()
	storedRows := make([]accountRow, 0, len(reg.Accounts))
	for i := range reg.Accounts {
		account := reg.Accounts[i]
		row := accountRow{
			Number:     i + 1,
			ID:         account.ID,
			Active:     matched != nil && matched.ID == account.ID,
			Stored:     true,
			Email:      account.Email,
			Alias:      account.Alias,
			AuthMethod: account.AuthMethod,
			AccountID:  account.AccountID,
			OrgName:    account.OrgName,
			KeyPreview: account.KeyPreview,
			Plan:       codex.FormatPlanLabel(account.PlanType),
			AddedAt:    timePtr(account.AddedAt),
			LastUsedAt: timePtr(account.LastUsedAt),
		}
		if row.Active {
			row.Source = string(currentSource)
		}
		if raw, err := a.Store.LoadToken(account.ID); err == nil {
			if af, err := codex.ParseAuthFile(raw); err == nil {
				row.token = af
				if expiry, ok := af.ExpiryTime(); ok {
					value := expiry
					row.ExpiresAt = &value
					row.Expired = !expiry.After(now)
				}
				if row.Email == "" {
					row.Email = af.Email()
				}
				if row.AuthMethod == "" {
					row.AuthMethod = af.EffectiveAuthMode()
				}
				if row.AccountID == "" {
					row.AccountID = af.AccountID()
				}
				if row.OrgName == "" {
					row.OrgName = af.OrgTitle()
				}
				if row.KeyPreview == "" {
					row.KeyPreview = af.KeyPreview()
				}
				if row.Plan == "" {
					if af.IsAPIKey() {
						row.Plan = "API Key"
					} else {
						row.Plan = codex.FormatPlanLabel(af.PlanType())
					}
				}
			}
		}
		storedRows = append(storedRows, row)
	}

	var currentRow *accountRow
	if current != nil {
		if matched != nil {
			for i := range storedRows {
				if storedRows[i].ID == matched.ID {
					copied := storedRows[i]
					currentRow = &copied
					break
				}
			}
		} else {
			plan := codex.FormatPlanLabel(current.PlanType())
			if current.IsAPIKey() {
				plan = "API Key"
			}
			row := accountRow{
				Active:     true,
				Stored:     false,
				Email:      current.Email(),
				AuthMethod: current.EffectiveAuthMode(),
				AccountID:  current.AccountID(),
				OrgName:    current.OrgTitle(),
				KeyPreview: current.KeyPreview(),
				Plan:       plan,
				Source:     string(currentSource),
				token:      current,
			}
			if expiry, ok := current.ExpiryTime(); ok {
				value := expiry
				row.ExpiresAt = &value
				row.Expired = !expiry.After(now)
			}
			currentRow = &row
		}
	}

	if !*noUsage {
		failures := map[string]int{}
		for code, count := range a.enrichUsage(storedRows) {
			failures[code] += count
		}
		if currentRow != nil {
			enriched := false
			for i := range storedRows {
				if storedRows[i].ID == currentRow.ID {
					*currentRow = storedRows[i]
					enriched = true
					break
				}
			}
			if !enriched {
				single := []accountRow{*currentRow}
				for code, count := range a.enrichUsage(single) {
					failures[code] += count
				}
				*currentRow = single[0]
			}
		}
		if !a.JSON {
			a.warnUsageFailures(failures)
		}
	}

	displayRows := storedRows
	if matched == nil && currentRow != nil {
		displayRows = append([]accountRow{*currentRow}, storedRows...)
	}
	if *activeOnly {
		if currentRow != nil {
			displayRows = []accountRow{*currentRow}
		} else {
			displayRows = nil
		}
	}

	if len(displayRows) == 0 {
		if a.JSON {
			if err := a.emitJSON(map[string]any{"accounts": []accountRow{}, "current": nil}); err != nil {
				return a.failCode("output_error", "", "could not write JSON output")
			}
			return 0
		}
		if *activeOnly && len(reg.Accounts) > 0 {
			fmt.Fprintln(a.Out, "No active account. Run \"codex-auth switch\" to choose one.")
			return 0
		}
		fmt.Fprintln(a.Out, "No accounts yet.")
		fmt.Fprintln(a.Out, "Sign in with codex and run \"codex-auth add\", or run \"codex-auth login\".")
		return 0
	}

	if a.JSON {
		if *activeOnly {
			storedRows = filterActiveRows(storedRows, matched)
		}
		payload := map[string]any{"accounts": storedRows}
		if currentRow != nil {
			payload["current"] = currentRow
		} else {
			payload["current"] = nil
		}
		if err := a.emitJSON(payload); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}

	if currentRow != nil && !currentRow.Stored {
		fmt.Fprintln(a.Out, a.yellow("The live codex account is not in the registry. Run \"codex-auth add\" to store it."))
		fmt.Fprintln(a.Out)
	}
	a.renderAccountRows(displayRows, now)
	if a.OutTTY && !*noUsage {
		hasQuota := false
		for _, row := range displayRows {
			if row.Usage != nil && (row.Usage.FiveHour != nil || row.Usage.Weekly != nil) {
				hasQuota = true
				break
			}
		}
		if hasQuota {
			fmt.Fprintln(a.Out)
			fmt.Fprintln(a.Out, a.dim("Tip: Run 'codex-auth list --all' or 'codex-auth usage --all' to inspect all rate-limit groups."))
		}
	}
	return 0
}

func filterActiveRows(rows []accountRow, matched *registry.Account) []accountRow {
	if matched == nil {
		return []accountRow{}
	}
	for _, row := range rows {
		if row.ID == matched.ID {
			return []accountRow{row}
		}
	}
	return []accountRow{}
}

func timePtr(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

func (a *App) cmdAdd(args []string) int {
	fs := a.newFlagSet("add")
	alias := fs.String("alias", "", "short name used by switch/remove queries")
	withAPIKey := fs.Bool("with-api-key", false, "read an OpenAI API key from stdin and store it")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageFor("add", "add takes no positional arguments")
	}
	if *alias != "" {
		if err := registry.ValidateAlias(*alias); err != nil {
			return a.usageFor("add", "%s", err)
		}
	}

	var raw []byte
	var source string
	activate := true

	if *withAPIKey {
		keyRaw, err := io.ReadAll(io.LimitReader(a.In, 4096))
		if err != nil {
			return a.failCode("input_error", "Pipe the key via stdin: printenv OPENAI_API_KEY | codex-auth add --with-api-key", "could not read API key from stdin")
		}
		built, err := codex.NewAPIKeyAuthJSON(string(keyRaw))
		if err != nil {
			return a.usageFor("add", "%s", err)
		}
		raw = built
		source = "stdin"
		activate = false
	} else {
		read, err := a.Storage.Read()
		if errors.Is(err, codex.ErrNoCredentials) {
			return a.failCode("credential_not_found", "Sign in with `codex login` first, or use `codex-auth login`.", "no codex credentials found")
		}
		if err != nil {
			return a.failCode("credential_error", "Run `codex-auth status` to check auth.json and keyring access.", "could not read the codex credential")
		}
		if _, err := codex.ParseAuthFile(read.Raw); err != nil {
			return a.failCode("credential_error", "Sign in with `codex login` again, or use `codex-auth login`.", "the live codex credential is invalid")
		}
		raw = read.Raw
		source = string(read.Source)
	}

	result, err := a.Store.Upsert(raw, *alias, activate)
	if err != nil {
		return a.registryFailure(err, "could not save the credential")
	}
	if activate {
		if err := a.ensureLiveInstallationID(result.Account.ID, true); err != nil {
			a.warn("could not set the installation id: %v", err)
		}
	}

	if a.JSON {
		if err := a.emitJSON(map[string]any{
			"created": result.Created,
			"account": result.Account,
			"source":  source,
		}); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}
	verb := "Updated"
	if result.Created {
		verb = "Added"
	}
	fmt.Fprintf(a.Out, "%s account %s [%s].\n", verb, result.Account.DisplayName(), result.Account.ID)
	return 0
}

func (a *App) cmdCurrent(args []string) int {
	fs := a.newFlagSet("current")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageFor("current", "current takes no arguments")
	}

	read, err := a.Storage.Read()
	if errors.Is(err, codex.ErrNoCredentials) {
		return a.failCode("credential_not_found", "Sign in with `codex login`, or use `codex-auth login`.", "no codex credentials found")
	}
	if err != nil {
		return a.failCode("credential_error", "Run `codex-auth status` to check credential storage.", "could not read the codex credential")
	}
	af, err := codex.ParseAuthFile(read.Raw)
	if err != nil {
		return a.failCode("credential_error", "Sign in again with `codex login` or `codex-auth login`.", "the live codex credential is invalid")
	}
	now := a.now()
	plan := codex.FormatPlanLabel(af.PlanType())
	if af.IsAPIKey() {
		plan = "API Key"
	}
	row := accountRow{
		Active:     true,
		Stored:     true,
		Email:      af.Email(),
		AuthMethod: af.EffectiveAuthMode(),
		AccountID:  af.AccountID(),
		OrgName:    af.OrgTitle(),
		KeyPreview: af.KeyPreview(),
		Plan:       plan,
		Source:     string(read.Source),
	}
	if expiry, ok := af.ExpiryTime(); ok {
		value := expiry
		row.ExpiresAt = &value
		row.Expired = !expiry.After(now)
	}
	if a.JSON {
		if err := a.emitJSON(row); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}
	name := row.displayName()
	fmt.Fprintf(a.Out, "%s\n", name)
	fmt.Fprintf(a.Out, "  source:  %s\n", read.Source)
	if row.Plan != "" {
		fmt.Fprintf(a.Out, "  plan:    %s\n", row.Plan)
	}
	if row.ExpiresAt != nil {
		fmt.Fprintf(a.Out, "  token:   %s\n", humanUntil(*row.ExpiresAt, now))
	}
	fmt.Fprintf(a.Out, "  method:  %s\n", valueOr(row.AuthMethod, "-"))
	if row.AccountID != "" {
		fmt.Fprintf(a.Out, "  account: %s\n", row.AccountID)
	}
	return 0
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
