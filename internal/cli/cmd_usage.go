package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
	"github.com/szxypi/codex-auth/internal/usage"
)

const usageGroupTimeout = 60 * time.Second
const usageGroupWorkers = 3

func (a *App) cmdUsage(args []string) int {
	fs := a.newFlagSet("usage")
	all := fs.Bool("all", false, "show every stored account")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 1 {
		return a.usageFor("usage", "usage accepts at most one query")
	}
	if *all && fs.NArg() > 0 {
		return a.usageFor("usage", "usage --all does not take a query")
	}
	if *all {
		return a.cmdUsageAll()
	}

	reg, err := a.Store.Load()
	if err != nil {
		return a.registryFailure(err, "could not read the account registry")
	}
	account, authFile, code := a.usageTarget(reg, fs.Arg(0))
	if code != 0 {
		return code
	}
	if a.UsageGroups == nil {
		return a.failCode("quota_error", "Try again later.", "quota provider is unavailable")
	}
	stop := a.startSpinner("Fetching quota...")
	groups, err := a.fetchUsageGroups(authFile)
	stop()
	if err != nil {
		return a.quotaFailure(err, usageLabel(account, authFile))
	}

	if a.JSON {
		payload := map[string]any{
			"account":    account,
			"email":      authFile.Email(),
			"plan":       groups.Plan,
			"updated_at": groups.UpdatedAt,
			"groups":     groups.Groups,
		}
		if groups.Credits != nil {
			payload["credits"] = groups.Credits
		}
		if err := a.emitJSON(payload); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}

	header := usageLabel(account, authFile)
	if groups.Plan != "" {
		header += " (" + groups.Plan + ")"
	}
	fmt.Fprintf(a.Out, "Account: %s\n", header)
	if len(groups.Groups) == 0 {
		fmt.Fprintln(a.Out, "No quota groups returned.")
		return 0
	}
	fmt.Fprintln(a.Out)
	a.renderUsageGroupTable(groups)
	if groups.Credits != nil && (groups.Credits.HasCredits || groups.Credits.Unlimited) {
		if groups.Credits.Unlimited {
			fmt.Fprintf(a.Out, "\nCredits: unlimited\n")
		} else if groups.Credits.Balance != nil {
			fmt.Fprintf(a.Out, "\nCredits balance: %.2f\n", *groups.Credits.Balance)
		}
	}
	return 0
}

func (a *App) fetchUsageGroups(token *codex.AuthFile) (usage.Groups, error) {
	ctx, cancel := context.WithTimeout(context.Background(), usageGroupTimeout)
	defer cancel()
	return a.UsageGroups.FetchGroups(ctx, token)
}

type usageAccount struct {
	row    accountRow
	token  *codex.AuthFile
	groups usage.Groups
	err    error
}

func (a *App) cmdUsageAll() int {
	if a.UsageGroups == nil {
		return a.failCode("quota_error", "Try again later.", "quota provider is unavailable")
	}
	reg, err := a.Store.Load()
	if err != nil {
		return a.registryFailure(err, "could not read the account registry")
	}
	if len(reg.Accounts) == 0 {
		return a.failCode("account_not_found", "Run `codex-auth add` or `codex-auth login` first.", "no stored accounts")
	}
	rows := a.pickerRows(reg.Accounts, reg.Active, accountNumbers(reg))
	accounts := make([]usageAccount, len(rows))
	for i := range rows {
		accounts[i].row = rows[i]
		if rows[i].token == nil {
			accounts[i].err = usage.ErrMissingAuth
			continue
		}
		if rows[i].token.IsAPIKey() {
			accounts[i].err = usage.ErrUnsupported
			continue
		}
		accounts[i].token = rows[i].token
	}

	ctx, cancel := context.WithTimeout(context.Background(), usageGroupTimeout)
	defer cancel()
	stop := a.startSpinner("Fetching quota groups...")
	defer stop()
	jobs := make(chan int)
	workers := usageGroupWorkers
	if len(accounts) < workers {
		workers = len(accounts)
	}
	var wait sync.WaitGroup
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for index := range jobs {
				if accounts[index].token == nil {
					continue
				}
				groups, err := a.UsageGroups.FetchGroups(ctx, accounts[index].token)
				accounts[index].groups = groups
				accounts[index].err = err
			}
		}()
	}
	for i := range accounts {
		if accounts[i].token != nil {
			jobs <- i
		}
	}
	close(jobs)
	wait.Wait()
	stop()

	if !a.JSON {
		failures := map[string]int{}
		for i := range accounts {
			if accounts[i].err != nil && !errors.Is(accounts[i].err, usage.ErrUnsupported) {
				failures[usage.ShortError(accounts[i].err)]++
			}
		}
		a.warnUsageFailures(failures)
	}

	if a.JSON {
		payload := make([]map[string]any, 0, len(accounts))
		for i := range accounts {
			item := map[string]any{
				"number": accounts[i].row.Number,
				"id":     accounts[i].row.ID,
				"email":  accounts[i].row.Email,
				"alias":  accounts[i].row.Alias,
				"active": accounts[i].row.Active,
				"plan":   accounts[i].row.Plan,
			}
			if accounts[i].err == nil {
				if accounts[i].groups.Plan != "" {
					item["plan"] = accounts[i].groups.Plan
				}
				item["updated_at"] = accounts[i].groups.UpdatedAt
				item["groups"] = accounts[i].groups.Groups
				if accounts[i].groups.Credits != nil {
					item["credits"] = accounts[i].groups.Credits
				}
			} else {
				item["usage_error"] = usage.ShortError(accounts[i].err)
			}
			payload = append(payload, item)
		}
		if err := a.emitJSON(map[string]any{"accounts": payload}); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
		return 0
	}

	a.renderUsageAllTable(accounts)
	return 0
}

func (a *App) renderUsageAllTable(accounts []usageAccount) {
	columns := []tableColumn{
		{Header: "#", Min: 2, Max: 2, Priority: 0, Right: true, Required: true},
		{Header: "", Min: 1, Max: 1, Priority: 0, Required: true},
		{Header: "ACCOUNT", Min: 16, Max: 36, Priority: 1, Required: true, Flex: true},
		{Header: "GROUP", Min: 12, Max: 24, Priority: 2, Required: true},
		{Header: "5H", Min: 5, Max: 5, Priority: 3, Right: true},
		{Header: "5H RESET", Min: 14, Max: 18, Priority: 4},
		{Header: "WEEKLY", Min: 8, Max: 8, Priority: 5, Right: true},
		{Header: "WEEKLY RESET", Min: 14, Max: 20, Priority: 6},
	}
	now := a.now()
	rows := make([]tableRow, 0, len(accounts)*3)
	for accountIndex, account := range accounts {
		if accountIndex > 0 {
			rows = append(rows, tableRow{Spacer: true})
		}
		label := account.row.displayName()
		marker := " "
		if account.row.Active {
			marker = a.bold(a.yellow("*"))
		}
		number := fmt.Sprintf("%02d", account.row.Number)
		if account.err != nil {
			rows = append(rows, tableRow{Cells: []string{
				number, marker, label, "(usage unavailable: " + usage.ShortError(account.err) + ")", "-", "-", "-", "-",
			}})
			continue
		}
		if len(account.groups.Groups) == 0 {
			rows = append(rows, tableRow{Cells: []string{number, marker, label, "(no quota groups returned)", "-", "-", "-", "-"}})
			continue
		}
		for i, group := range account.groups.Groups {
			rowNumber := ""
			rowMarker := ""
			rowLabel := ""
			if i == 0 {
				rowNumber = number
				rowMarker = marker
				rowLabel = label
			}
			five := groupBucket(group, "5h")
			weekly := groupBucket(group, "weekly")
			rows = append(rows, tableRow{Cells: []string{
				rowNumber,
				rowMarker,
				rowLabel,
				group.Name,
				a.groupPercent(five),
				formatGroupReset(five, now),
				a.groupPercent(weekly),
				formatGroupReset(weekly, now),
			}})
		}
	}
	a.renderTable(a.Out, a.tableWidth(), columns, rows, "\n")
}

func (a *App) renderUsageGroupTable(groups usage.Groups) {
	columns := []tableColumn{
		{Header: "GROUP", Min: 14, Max: 28, Priority: 0, Required: true, Flex: true},
		{Header: "5H", Min: 5, Max: 5, Priority: 1, Right: true},
		{Header: "5H RESET", Min: 14, Max: 18, Priority: 2},
		{Header: "WEEKLY", Min: 8, Max: 8, Priority: 3, Right: true},
		{Header: "WEEKLY RESET", Min: 14, Max: 20, Priority: 4},
	}
	now := a.now()
	rows := make([]tableRow, 0, len(groups.Groups))
	for _, group := range groups.Groups {
		five := groupBucket(group, "5h")
		weekly := groupBucket(group, "weekly")
		rows = append(rows, tableRow{Cells: []string{
			group.Name,
			a.groupPercent(five),
			formatGroupReset(five, now),
			a.groupPercent(weekly),
			formatGroupReset(weekly, now),
		}})
	}
	a.renderTable(a.Out, a.tableWidth(), columns, rows, "\n")
}

func (a *App) groupPercent(bucket *usage.Bucket) string {
	if bucket == nil {
		return "-"
	}
	return a.quotaPercent(bucket.RemainingPercent, false)
}

func groupBucket(group usage.Group, window string) *usage.Bucket {
	var best *usage.Bucket
	for i := range group.Buckets {
		bucket := &group.Buckets[i]
		if normalizeUsageWindow(bucket.Window) != window {
			continue
		}
		if best == nil || bucket.RemainingPercent < best.RemainingPercent {
			best = bucket
		}
	}
	return best
}

func normalizeUsageWindow(window string) string {
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "5h", "5-hour", "five_hour", "five-hour":
		return "5h"
	case "weekly", "week":
		return "weekly"
	default:
		return ""
	}
}

func formatGroupReset(bucket *usage.Bucket, now time.Time) string {
	if bucket == nil || bucket.ResetTime == nil {
		return "-"
	}
	return formatResetTime(*bucket.ResetTime, now)
}

func (a *App) usageTarget(reg *registry.Registry, query string) (*registry.Account, *codex.AuthFile, int) {
	if query != "" {
		selected, code := a.resolveOne(reg, query, "Select an account for usage")
		if code != 0 {
			return nil, nil, code
		}
		raw, err := a.Store.LoadToken(selected.ID)
		if err != nil {
			return nil, nil, a.failCode("registry_error", "Run `codex-auth status` to check storage health.", "could not read the stored credential for %s", selected.DisplayName())
		}
		authFile, err := codex.ParseAuthFile(raw)
		if err != nil {
			return nil, nil, a.failCode("credential_error", "Remove and re-add the account, or sign in again with `codex-auth login`.", "stored credential for %s is unusable", selected.DisplayName())
		}
		return selected, authFile, 0
	}

	read, err := a.Storage.Read()
	if err == nil {
		authFile, parseErr := codex.ParseAuthFile(read.Raw)
		if parseErr != nil {
			return nil, nil, a.failCode("credential_error", "Sign in with codex again, or use `codex-auth login`.", "the live codex credential is invalid")
		}
		matched, _ := reg.Match(read.Raw)
		return matched, authFile, 0
	}
	if !errors.Is(err, codex.ErrNoCredentials) {
		return nil, nil, a.failCode("credential_error", "Run `codex-auth status` to check credential storage.", "could not read the live codex credential")
	}
	if reg.Active == "" {
		return nil, nil, a.failCode("credential_not_found", "Sign in with `codex login` first, or use `codex-auth login`.", "no live or active codex credential")
	}
	selected := reg.FindByID(reg.Active)
	if selected == nil {
		return nil, nil, a.failCode("credential_not_found", "Run `codex-auth list` to check the active account.", "the active account is no longer stored")
	}
	raw, err := a.Store.LoadToken(selected.ID)
	if err != nil {
		return nil, nil, a.failCode("registry_error", "Run `codex-auth status` to check storage health.", "could not read the stored credential for %s", selected.DisplayName())
	}
	authFile, err := codex.ParseAuthFile(raw)
	if err != nil {
		return nil, nil, a.failCode("credential_error", "Remove and re-add the account, or sign in again with `codex-auth login`.", "stored credential for %s is unusable", selected.DisplayName())
	}
	return selected, authFile, 0
}

func (a *App) quotaFailure(err error, label string) int {
	code := "quota_error"
	hint := "Try again later."
	switch {
	case errors.Is(err, usage.ErrMissingAuth), errors.Is(err, usage.ErrRefresh), errors.Is(err, usage.ErrAuth):
		code = "credential_error"
		hint = "Sign in again with `codex-auth login`."
	case errors.Is(err, usage.ErrForbidden), errors.Is(err, usage.ErrUnsupported):
		hint = "API key accounts and unsupported plans do not expose ChatGPT usage quota."
	}
	return a.failCode(code, hint, "could not fetch quota details for %s (%s)", label, usage.ShortError(err))
}

func usageLabel(account *registry.Account, authFile *codex.AuthFile) string {
	if account != nil {
		return account.DisplayName()
	}
	if authFile != nil {
		if email := authFile.Email(); email != "" {
			return email + " (live)"
		}
		if authFile.IsAPIKey() {
			return "API Key " + authFile.KeyPreview() + " (live)"
		}
	}
	return "the live account"
}
