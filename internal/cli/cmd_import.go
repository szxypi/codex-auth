package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
)

func (a *App) cmdImport(args []string) int {
	fs := a.newFlagSet("import")
	alias := fs.String("alias", "", "alias for a single imported file")
	activate := fs.Bool("activate", false, "activate a single imported file")
	purge := fs.Bool("purge", false, "rebuild the registry from stored snapshots")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}
	if *purge {
		if *alias != "" || *activate {
			return a.usageFor("import", "--purge cannot be combined with --alias or --activate")
		}
		if fs.NArg() != 0 {
			return a.usageFor("import", "import --purge does not take a path")
		}
		return a.purgeRegistry()
	}
	if fs.NArg() != 1 {
		return a.usageFor("import", "import takes exactly one file or directory")
	}
	if *alias != "" {
		if err := registry.ValidateAlias(*alias); err != nil {
			return a.usageFor("import", "%s", err)
		}
	}
	path := fs.Arg(0)
	info, err := os.Stat(path)
	if err != nil {
		return a.failCode("import_failed", "Check the path and permissions.", "could not access %s", path)
	}

	var files []string
	fromDirectory := info.IsDir()
	if fromDirectory {
		if *alias != "" || *activate {
			return a.usageFor("import", "--alias and --activate only work when importing a single file")
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return a.failCode("import_failed", "Check the directory permissions.", "could not read %s", path)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
				continue
			}
			if strings.EqualFold(entry.Name(), "registry.json") {
				continue
			}
			files = append(files, filepath.Join(path, entry.Name()))
		}
		sort.Strings(files)
		if len(files) == 0 {
			return a.failCode("import_failed", "Put Codex auth.json files in the directory.", "no JSON credential files found in %s", path)
		}
	} else {
		files = []string{path}
	}

	report := importReport{Files: []transferEvent{}, Imported: []registry.Account{}}
	var singleRaw []byte
	for _, file := range files {
		event := transferEvent{Path: file}
		raw, err := os.ReadFile(file)
		if err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "unreadable"
			report.Files = append(report.Files, event)
			continue
		}
		plain, err := a.Store.DecodeToken(raw)
		if err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "unreadable"
			report.Files = append(report.Files, event)
			continue
		}
		if _, err := codex.ParseAuthFile(plain); err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "invalid credential"
			report.Files = append(report.Files, event)
			continue
		}

		aliasValue := ""
		activateValue := false
		if !fromDirectory {
			aliasValue = *alias
			activateValue = *activate
		}
		result, err := a.Store.Upsert(plain, aliasValue, activateValue)
		if err != nil {
			if errors.Is(err, registry.ErrBackup) {
				return a.failCode("backup_error", "Check the backup directory permissions.", "could not back up the account registry")
			}
			event.Outcome = outcomeSkipped
			event.Reason = "registry error"
			report.Files = append(report.Files, event)
			continue
		}

		account := result.Account
		event.Outcome = outcomeImported
		if !result.Created {
			event.Outcome = outcomeUpdated
		}
		event.Account = &account
		report.Files = append(report.Files, event)
		report.Imported = append(report.Imported, account)
		if !fromDirectory {
			singleRaw = plain
		}
	}
	summarizeImport(&report)

	if *activate && !fromDirectory && singleRaw != nil && len(report.Imported) == 1 {
		a.saveLiveAccount()
		claimLive := a.retainLiveInstallationID()
		writeReport := a.Storage.Write(singleRaw)
		if !writeReport.OK() {
			if errors.Is(writeReport.Error(), codex.ErrBackup) {
				return a.failCode("backup_error", fmt.Sprintf("The account is imported; fix backup permissions and run `codex-auth switch %s`.", report.Imported[0].ID), "could not back up the current codex credential")
			}
			return a.errorDoc(1, ErrorDoc{
				Code:    "state_uncertain",
				Message: "imported the account but could not write the codex credential",
				Hint:    fmt.Sprintf("Run `codex-auth switch %s` after fixing credential storage.", report.Imported[0].ID),
			})
		}
		if err := a.ensureLiveInstallationID(report.Imported[0].ID, claimLive); err != nil {
			a.warn("could not set the installation id: %v", err)
		}
		report.Activated = true
	}

	if a.JSON {
		if err := a.emitJSON(report); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
	} else {
		a.renderImportReport(&report)
	}
	if report.Summary.Imported+report.Summary.Updated == 0 && report.Summary.Skipped > 0 {
		return 1
	}
	return 0
}

func (a *App) purgeRegistry() int {
	files, err := a.accountSnapshotFiles()
	if err != nil {
		return a.failCode("import_failed", "Check storage permissions.", "could not read account snapshots")
	}
	if len(files) == 0 {
		return a.failCode("import_failed", "Store an account first.", "no account snapshots to rebuild from")
	}

	old, err := a.Store.Load()
	if err != nil {
		a.warn("could not read the previous registry; rebuilding without aliases: %v", err)
		old = nil
	}
	byID := map[string]registry.Account{}
	bySubject := map[string][]registry.Account{}
	if old != nil {
		for _, account := range old.Accounts {
			byID[account.ID] = account
			if account.Subject != "" {
				bySubject[account.Subject] = append(bySubject[account.Subject], account)
			}
		}
	}

	report := importReport{Files: []transferEvent{}, Imported: []registry.Account{}, Rebuilt: true}
	reg := &registry.Registry{Version: registry.Version}
	if old != nil && old.Config != nil {
		reg.Config = old.Config
	}
	seen := map[string]bool{}
	for _, file := range files {
		event := transferEvent{Path: file}
		raw, err := os.ReadFile(file)
		if err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "unreadable"
			report.Files = append(report.Files, event)
			continue
		}
		plain, err := a.Store.DecodeToken(raw)
		if err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "unreadable"
			report.Files = append(report.Files, event)
			continue
		}
		account, err := registry.AccountFromRaw(plain)
		if err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "invalid credential"
			report.Files = append(report.Files, event)
			continue
		}
		if err := a.Store.SaveToken(account.ID, plain); err != nil {
			event.Outcome = outcomeSkipped
			event.Reason = "could not encrypt credential"
			report.Files = append(report.Files, event)
			continue
		}
		if prev, ok := byID[account.ID]; ok {
			account.Alias = prev.Alias
			if !prev.AddedAt.IsZero() {
				account.AddedAt = prev.AddedAt
			}
			if !prev.LastUsedAt.IsZero() {
				account.LastUsedAt = prev.LastUsedAt
			}
		} else if matches := bySubject[account.Subject]; len(matches) == 1 && matches[0].SameScope(account.AuthMethod, account.AccountID) {
			account.Alias = matches[0].Alias
			if !matches[0].AddedAt.IsZero() {
				account.AddedAt = matches[0].AddedAt
			}
			if !matches[0].LastUsedAt.IsZero() {
				account.LastUsedAt = matches[0].LastUsedAt
			}
		}
		if seen[account.ID] {
			event.Outcome = outcomeSkipped
			event.Reason = "duplicate account"
			report.Files = append(report.Files, event)
			continue
		}
		seen[account.ID] = true
		reg.Accounts = append(reg.Accounts, account)
		event.Outcome = outcomeImported
		event.Account = &account
		report.Files = append(report.Files, event)
		report.Imported = append(report.Imported, account)
	}
	summarizeImport(&report)

	if len(reg.Accounts) == 0 {
		return a.failCode("import_failed", "Fix or replace the stored snapshots.", "no valid account snapshots found")
	}

	if read, err := a.Storage.Read(); err == nil {
		if matched, _ := reg.Match(read.Raw); matched != nil {
			reg.Active = matched.ID
		}
	}
	if reg.Active == "" && old != nil && old.Active != "" && reg.FindByID(old.Active) != nil {
		reg.Active = old.Active
	}
	if reg.Active == "" {
		reg.Active = reg.Accounts[0].ID
	}
	if old != nil && old.Previous != "" && old.Previous != reg.Active && reg.FindByID(old.Previous) != nil {
		reg.Previous = old.Previous
	}
	reg.SortAccounts()

	if err := a.Store.Save(reg); err != nil {
		return a.registryFailure(err, "could not write the rebuilt registry")
	}
	report.Active = reg.Active
	report.Previous = reg.Previous

	if a.JSON {
		if err := a.emitJSON(report); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
	} else {
		a.renderImportReport(&report)
	}
	return 0
}

func (a *App) accountSnapshotFiles() ([]string, error) {
	entries, err := os.ReadDir(a.Store.AccountsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		files = append(files, filepath.Join(a.Store.AccountsDir, entry.Name()))
	}
	sort.Strings(files)
	return files, nil
}

func (a *App) cmdExport(args []string) int {
	fs := a.newFlagSet("export")
	dir := fs.String("dir", ".", "destination directory")
	if ok, code := a.parseFlags(fs, args); !ok {
		return code
	}

	reg, err := a.Store.Load()
	if err != nil {
		return a.failCode("registry_error", "Run `codex-auth status` or `codex-auth path` to check storage.", "could not read the account registry")
	}
	if len(reg.Accounts) == 0 {
		return a.failCode("account_not_found", "Run `codex-auth add` or `codex-auth login` first.", "no stored accounts to export")
	}

	var targets []registry.Account
	if fs.NArg() == 0 {
		targets = append(targets, reg.Accounts...)
	} else {
		for _, query := range fs.Args() {
			account, code := a.resolveOne(reg, query, "Select an account to export")
			if code != 0 {
				return code
			}
			targets = append(targets, *account)
		}
		targets = dedupeAccounts(targets)
	}

	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return a.failCode("export_failed", "Check the destination path and permissions.", "could not create export directory %s", *dir)
	}

	report := exportReport{
		Directory: *dir,
		Files:     make([]transferEvent, 0, len(targets)),
		Exported:  make([]exportedAccount, 0, len(targets)),
	}
	usedPaths := map[string]bool{}
	for _, account := range targets {
		accCopy := account
		raw, err := a.Store.LoadToken(account.ID)
		if err != nil {
			report.Files = append(report.Files, transferEvent{
				Outcome: outcomeSkipped,
				Reason:  "snapshot unreadable",
				Account: &accCopy,
			})
			report.Summary.Skipped++
			continue
		}
		dest := uniqueExportPath(*dir, account, usedPaths)
		if err := codex.WriteFileAtomic(dest, raw, 0o600); err != nil {
			report.Files = append(report.Files, transferEvent{
				Path:    dest,
				Outcome: outcomeSkipped,
				Reason:  "write failed",
				Account: &accCopy,
			})
			report.Summary.Skipped++
			continue
		}
		report.Files = append(report.Files, transferEvent{
			Path:    dest,
			Outcome: outcomeExported,
			Account: &accCopy,
		})
		report.Exported = append(report.Exported, exportedAccount{Account: accCopy, Path: dest})
		report.Summary.Exported++
	}
	report.Summary.Total = len(report.Files)

	if a.JSON {
		if err := a.emitJSON(report); err != nil {
			return a.failCode("output_error", "", "could not write JSON output")
		}
	} else {
		a.renderExportReport(&report)
	}
	if report.Summary.Exported == 0 && report.Summary.Skipped > 0 {
		return 1
	}
	return 0
}

func uniqueExportPath(dir string, account registry.Account, used map[string]bool) string {
	name := account.Alias
	if name == "" {
		name = account.Email
	}
	if name == "" {
		name = account.ID
	}
	base := sanitizeFilename(name) + "-" + shortID(account.ID)
	dest := filepath.Join(dir, base+".json")
	for i := 2; used[dest]; i++ {
		dest = filepath.Join(dir, fmt.Sprintf("%s-%d.json", base, i))
	}
	used[dest] = true
	return dest
}
