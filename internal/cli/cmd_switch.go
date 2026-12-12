package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
)

func (a *App) cmdSwitch(args []string) int {
	fs := a.newFlagSet("switch")
	live := fs.Bool("live", false, "interactive live view")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 1 {
		return a.usageFor("switch", "switch accepts at most one query")
	}
	if *live {
		if fs.NArg() > 0 {
			return a.usageFor("switch", "switch --live does not take a query")
		}
		return a.runLive(liveModeSwitch, false)
	}
	if a.JSON && fs.NArg() == 0 {
		return a.usageFor("switch", "switch --json requires a query")
	}

	reg, err := a.Store.Load()
	if err != nil {
		return a.failCode("registry_error", "Run `codex-auth status` or `codex-auth path` to check storage.", "could not read the account registry")
	}
	if len(reg.Accounts) == 0 {
		return a.failCode("account_not_found", "Run `codex-auth add` or `codex-auth login` first.", "no stored accounts")
	}

	var account *registry.Account
	if fs.NArg() == 1 && fs.Arg(0) == "-" {
		if reg.Previous == "" {
			return a.failCode("previous_not_found", "Switch to another account first, then use `codex-auth switch -`.", "no previous account")
		}
		account = reg.FindByID(reg.Previous)
		if account == nil {
			return a.failCode("previous_not_found", "Switch to another account first, then use `codex-auth switch -`.", "the previous account is no longer stored")
		}
	} else if fs.NArg() == 1 {
		selected, code := a.resolveOneWithUsage(reg, fs.Arg(0), "Select an account to activate")
		if code != 0 {
			return code
		}
		account = selected
	} else {
		selected, err := a.chooseAccountWithUsage(reg.Accounts, reg.Active, "Select an account to activate", accountNumbers(reg))
		if errors.Is(err, errCancelled) {
			fmt.Fprintln(a.Err, "cancelled")
			return 1
		}
		if err != nil {
			return a.failCode("selection_failed", "Run `codex-auth list` and pass a query instead.", "could not select an account")
		}
		account = selected
	}

	res, code := a.switchAccount(reg, account)
	if code != 0 {
		return code
	}

	if a.JSON {
		for _, warning := range res.Warnings {
			a.warn("%s", warning)
		}
		if err := a.emitJSON(map[string]any{
			"account": res.Account,
			"written": res.Report.Written,
		}); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}

	a.printSwitchSummary(fmt.Sprintf("Switched to %s.", res.Account.DisplayName()), res)
	return 0
}

func (a *App) printSwitchSummary(title string, res *switchResult) {
	fmt.Fprintf(a.Out, "%s %s\n", a.green("✔"), a.bold(title))
	if len(res.Written) > 0 {
		fmt.Fprintf(a.Out, "  %s Wrote %s.\n", a.dim("•"), strings.Join(res.Written, " and "))
	}
	for _, warning := range res.Warnings {
		if strings.Contains(warning, "access token is expired") {
			fmt.Fprintf(a.Out, "  %s %s\n", a.yellow("!"), a.dim("Notice: access token expired; codex will auto-refresh on next run."))
		} else {
			fmt.Fprintf(a.Err, "%s %s\n", a.yellow("warning:"), warning)
		}
	}
	fmt.Fprintf(a.Out, "\n%s\n", a.dim("Tip: Restart running codex sessions to pick up the new credential."))
}

type switchResult struct {
	Account  *registry.Account
	Report   codex.WriteReport
	Written  []string
	Warnings []string
}

func (a *App) switchAccount(reg *registry.Registry, account *registry.Account) (*switchResult, int) {
	now := a.now()
	var warnings []string

	raw, err := a.Store.LoadToken(account.ID)
	if err != nil {
		return nil, a.failCode("registry_error", "Run `codex-auth status` to check storage health.", "could not read the stored credential for %s", account.DisplayName())
	}
	af, err := codex.ParseAuthFile(raw)
	if err != nil {
		return nil, a.failCode("credential_error", "Remove and re-add the account, or sign in again with `codex-auth login`.", "stored credential for %s is unusable", account.DisplayName())
	}
	if !af.IsAPIKey() {
		if af.Expired(now) {
			if !af.HasRefreshToken() {
				return nil, a.failCode("credential_error", "Sign in again with `codex-auth login`.", "%s has an expired access token and no refresh token", account.DisplayName())
			}
			warnings = append(warnings, "the access token is expired; codex will refresh it on next start")
		} else if !af.HasRefreshToken() {
			warnings = append(warnings, "this snapshot has no refresh token; it will stop working when the access token expires")
		}
	}

	claimLive := a.retainLiveInstallationID()
	report := a.Storage.Write(raw)
	if !report.OK() {
		if errors.Is(report.Error(), codex.ErrBackup) {
			return nil, a.failCode("backup_error", "Check the backup directory permissions.", "could not back up the current codex credential")
		}
		return nil, a.failCode("credential_write_failed", "Run `codex-auth status` to check auth.json and keyring access.", "could not write the codex credential")
	}
	if err := report.Error(); err != nil {
		warnings = append(warnings, err.Error())
	}
	if err := a.ensureLiveInstallationID(account.ID, claimLive); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not set the installation id: %v", err))
	}

	written := make([]string, 0, len(report.Written))
	for _, source := range report.Written {
		if source == codex.SourceKeyring {
			written = append(written, "OS keyring")
		} else {
			written = append(written, "auth.json")
		}
	}

	for i := range reg.Accounts {
		if reg.Accounts[i].ID == account.ID {
			reg.Accounts[i].LastUsedAt = now.UTC()
			if email := af.Email(); email != "" {
				reg.Accounts[i].Email = email
			}
			if accID := af.AccountID(); accID != "" {
				reg.Accounts[i].AccountID = accID
			}
			if org := af.OrgTitle(); org != "" {
				reg.Accounts[i].OrgName = org
			}
			if plan := af.PlanType(); plan != "" {
				reg.Accounts[i].PlanType = plan
			}
			break
		}
	}
	if reg.Active != "" && reg.Active != account.ID {
		reg.Previous = reg.Active
	}
	if reg.Previous == account.ID {
		reg.Previous = ""
	}
	reg.Active = account.ID
	if err := a.Store.Save(reg); err != nil {
		return nil, a.registryFailure(err, "activated the credential, but could not update the registry")
	}

	return &switchResult{
		Account:  reg.FindByID(account.ID),
		Report:   report,
		Written:  written,
		Warnings: warnings,
	}, 0
}
