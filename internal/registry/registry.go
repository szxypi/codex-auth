package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/szxypi/codex-auth/internal/backup"
	"github.com/szxypi/codex-auth/internal/codex"
)

const Version = 1

var ErrBackup = errors.New("registry backup failed")

const snapshotEncryption = "aes-gcm-v1"

type Account struct {
	ID          string    `json:"id"`
	Email       string    `json:"email,omitempty"`
	Subject     string    `json:"sub,omitempty"`
	AccountID   string    `json:"account_id,omitempty"`
	OrgName     string    `json:"org_name,omitempty"`
	PlanType    string    `json:"plan_type,omitempty"`
	KeyPreview  string    `json:"key_preview,omitempty"`
	Alias       string    `json:"alias,omitempty"`
	AuthMethod  string    `json:"auth_method,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	LastUsedAt  time.Time `json:"last_used_at,omitempty"`
}

func (a Account) DisplayName() string {
	base := a.ID
	emailOrKey := a.Email
	if emailOrKey == "" && a.KeyPreview != "" {
		emailOrKey = "API Key " + a.KeyPreview
	}
	switch {
	case a.Alias != "" && emailOrKey != "":
		base = a.Alias + " (" + emailOrKey + ")"
	case emailOrKey != "":
		base = emailOrKey
	case a.Alias != "":
		base = a.Alias
	}
	if a.OrgName != "" {
		return base + " [" + a.OrgName + "]"
	}
	return base
}

type Config struct {
	LiveIntervalSeconds int    `json:"live_interval_seconds,omitempty"`
	SnapshotEncryption  string `json:"snapshot_encryption,omitempty"`
}

type Registry struct {
	Version  int       `json:"version"`
	Active   string    `json:"active,omitempty"`
	Previous string    `json:"previous,omitempty"`
	Config   *Config   `json:"config,omitempty"`
	Accounts []Account `json:"accounts"`
}

func (r *Registry) LiveIntervalSeconds() int {
	if r == nil || r.Config == nil {
		return 0
	}
	return r.Config.LiveIntervalSeconds
}

type Store struct {
	Dir         string
	AccountsDir string
	ProfilesDir string
	Registry    string
	Vault       *codex.SnapshotVault
	Backups     *backup.Store
}

func DefaultStore() (*Store, error) {
	if dir := strings.TrimSpace(os.Getenv("CODEX_AUTH_HOME")); dir != "" {
		return NewStore(dir), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("resolve config directory: %w", err)
	}
	return NewStore(filepath.Join(base, "codex-auth")), nil
}

func NewStore(dir string) *Store {
	vault := codex.NewSnapshotVault(filepath.Join(dir, "encryption.key"))
	backups := backup.New(filepath.Join(dir, "backups"))
	backups.SetCodec(vault)
	return &Store{
		Dir:         dir,
		AccountsDir: filepath.Join(dir, "accounts"),
		ProfilesDir: filepath.Join(dir, "profiles"),
		Registry:    filepath.Join(dir, "registry.json"),
		Vault:       vault,
		Backups:     backups,
	}
}

func (s *Store) Load() (*Registry, error) {
	raw, err := os.ReadFile(s.Registry)
	if errors.Is(err, os.ErrNotExist) {
		return &Registry{Version: Version, Config: &Config{SnapshotEncryption: snapshotEncryption}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read registry: %w", err)
	}
	var reg Registry
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, fmt.Errorf("parse registry %s: %w", s.Registry, err)
	}
	if err := normalizeRegistry(&reg); err != nil {
		return nil, err
	}
	seenIDs := make(map[string]bool, len(reg.Accounts))
	seenAliases := make(map[string]string, len(reg.Accounts))
	for i := range reg.Accounts {
		account := &reg.Accounts[i]
		if err := validateID(account.ID); err != nil {
			return nil, fmt.Errorf("registry account %d: %w", i+1, err)
		}
		if seenIDs[account.ID] {
			return nil, fmt.Errorf("registry contains duplicate account id %q", account.ID)
		}
		seenIDs[account.ID] = true
		if account.Alias != "" {
			key := strings.ToLower(account.Alias)
			if other, exists := seenAliases[key]; exists && other != account.ID {
				return nil, fmt.Errorf("registry alias %q is used by multiple accounts", account.Alias)
			}
			seenAliases[key] = account.ID
		}
	}
	if reg.Active != "" && !seenIDs[reg.Active] {
		reg.Active = ""
	}
	if reg.Previous != "" && !seenIDs[reg.Previous] {
		reg.Previous = ""
	}
	if reg.Previous == reg.Active {
		reg.Previous = ""
	}
	reg.SortAccounts()
	if s.Backups != nil {
		if err := s.Backups.EncryptAll(); err != nil {
			return nil, fmt.Errorf("encrypt existing backups: %w", err)
		}
	}
	return &reg, nil
}

func normalizeRegistry(reg *Registry) error {
	if reg.Version == 0 {
		reg.Version = Version
	}
	if reg.Version > Version {
		return fmt.Errorf("registry version %d is newer than supported version %d", reg.Version, Version)
	}
	if reg.Config == nil {
		reg.Config = &Config{}
	}
	if reg.Config.SnapshotEncryption == "" {
		reg.Config.SnapshotEncryption = snapshotEncryption
	}
	return nil
}

func (s *Store) Save(reg *Registry) error {
	if err := normalizeRegistry(reg); err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create registry directory: %w", err)
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return fmt.Errorf("harden registry directory: %w", err)
	}
	raw, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode registry: %w", err)
	}
	raw = append(raw, '\n')

	existing, readErr := os.ReadFile(s.Registry)
	switch {
	case readErr == nil:
		if bytes.Equal(existing, raw) {
			return os.Chmod(s.Registry, 0o600)
		}
		if s.Backups != nil {
			if err := s.Backups.Snapshot(backup.Registry, existing); err != nil {
				return fmt.Errorf("%w: %v", ErrBackup, err)
			}
		}
	case errors.Is(readErr, os.ErrNotExist):
	default:
		return fmt.Errorf("read registry for backup: %w", readErr)
	}
	return writeFileAtomic(s.Registry, raw, 0o600)
}

func (s *Store) AccountTokenPath(id string) (string, error) {
	if err := validateID(id); err != nil {
		return "", err
	}
	return filepath.Join(s.AccountsDir, id+".json"), nil
}

func (s *Store) SaveToken(id string, raw []byte) error {
	if _, err := codex.ParseAuthFile(raw); err != nil {
		return err
	}
	path, err := s.AccountTokenPath(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.AccountsDir, 0o700); err != nil {
		return fmt.Errorf("create accounts directory: %w", err)
	}
	if err := os.Chmod(s.AccountsDir, 0o700); err != nil {
		return fmt.Errorf("harden accounts directory: %w", err)
	}
	encoded := raw
	if s.Vault != nil {
		encoded, err = s.Vault.Encode(raw)
		if err != nil {
			return fmt.Errorf("encrypt account %s: %w", id, err)
		}
	}
	if existing, err := os.ReadFile(path); err == nil {
		encrypted := s.Vault != nil && s.Vault.IsEncrypted(existing)
		existingPlain := existing
		if encrypted {
			if decoded, err := s.Vault.Decode(existing); err == nil {
				existingPlain = decoded
			}
		}
		if bytes.Equal(existingPlain, raw) && (encrypted || s.Vault == nil) {
			return os.Chmod(path, 0o600)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeFileAtomic(path, encoded, 0o600)
}

func (s *Store) LoadToken(id string) ([]byte, error) {
	path, err := s.AccountTokenPath(id)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read account %s: %w", id, err)
	}
	plain := raw
	if s.Vault != nil {
		plain, err = s.Vault.Decode(raw)
		if err != nil {
			return nil, fmt.Errorf("decrypt account %s: %w", id, err)
		}
		if !s.Vault.IsEncrypted(raw) {
			if err := s.SaveToken(id, plain); err != nil {
				return nil, fmt.Errorf("encrypt account %s: %w", id, err)
			}
		}
	}
	return plain, nil
}

func (s *Store) DecodeToken(raw []byte) ([]byte, error) {
	if s.Vault == nil {
		return raw, nil
	}
	return s.Vault.Decode(raw)
}

func (s *Store) ProfileDir(id string) string {
	if s == nil || s.ProfilesDir == "" || validateID(id) != nil {
		return ""
	}
	return filepath.Join(s.ProfilesDir, id)
}

func (s *Store) IsolatedProfileDir(id string) string {
	if s == nil || s.ProfilesDir == "" || validateID(id) != nil {
		return ""
	}
	return filepath.Join(s.ProfilesDir, id+"-isolated")
}

func (s *Store) HasProfileDir(id string) bool {
	dir := s.ProfileDir(id)
	if dir == "" {
		return false
	}
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

func (s *Store) InstallationIDPath(id string) (string, error) {
	if err := validateID(id); err != nil {
		return "", err
	}
	return filepath.Join(s.AccountsDir, id+".installation_id"), nil
}

func (s *Store) SaveInstallationID(id, value string) error {
	value = codex.NormalizeInstallationID(value)
	if value == "" {
		return codex.ErrInvalidInstallationID
	}
	owner, err := s.InstallationOwner(value)
	if err != nil {
		return err
	}
	if owner != "" && owner != id {
		return fmt.Errorf("installation id already belongs to %s", owner)
	}
	path, err := s.InstallationIDPath(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.AccountsDir, 0o700); err != nil {
		return fmt.Errorf("create accounts directory: %w", err)
	}
	if err := os.Chmod(s.AccountsDir, 0o700); err != nil {
		return fmt.Errorf("harden accounts directory: %w", err)
	}
	return writeFileAtomic(path, []byte(value), 0o600)
}

func (s *Store) LoadInstallationID(id string) (string, error) {
	path, err := s.InstallationIDPath(id)
	if err != nil {
		return "", err
	}
	value, err := codex.ReadInstallationID(path)
	if err != nil {
		if errors.Is(err, codex.ErrInvalidInstallationID) {
			return "", fmt.Errorf("account %s: %w", id, err)
		}
		return "", err
	}
	return value, nil
}

func (s *Store) InstallationOwner(value string) (string, error) {
	value = codex.NormalizeInstallationID(value)
	if value == "" {
		return "", codex.ErrInvalidInstallationID
	}
	entries, err := os.ReadDir(s.AccountsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read installation ids: %w", err)
	}
	const suffix = ".installation_id"
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), suffix) {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), suffix)
		if validateID(id) != nil {
			continue
		}
		stored, err := codex.ReadInstallationID(filepath.Join(s.AccountsDir, entry.Name()))
		if errors.Is(err, codex.ErrInvalidInstallationID) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("read installation id for %s: %w", id, err)
		}
		if stored == value {
			return id, nil
		}
	}
	return "", nil
}

func (s *Store) DeleteToken(id string) error {
	path, err := s.AccountTokenPath(id)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete account %s: %w", id, err)
	}
	if installPath, err := s.InstallationIDPath(id); err == nil {
		if err := os.Remove(installPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("delete installation id for %s: %w", id, err)
		}
	}
	if profileDir := s.ProfileDir(id); profileDir != "" {
		_ = os.RemoveAll(profileDir)
	}
	if isolatedDir := s.IsolatedProfileDir(id); isolatedDir != "" {
		_ = os.RemoveAll(isolatedDir)
	}
	return nil
}

type CleanReport struct {
	Backups   []string `json:"backups"`
	Snapshots []string `json:"snapshots"`
	Preserved bool     `json:"preserved,omitempty"`
}

func (s *Store) Clean(dryRun bool) (CleanReport, error) {
	report := CleanReport{Backups: []string{}, Snapshots: []string{}}
	if s.Backups != nil {
		names, err := s.Backups.PruneAll(backup.Retention, dryRun)
		if err != nil {
			return report, err
		}
		report.Backups = append(report.Backups, names...)
	}
	if _, err := os.Stat(s.Registry); errors.Is(err, os.ErrNotExist) {
		report.Preserved = true
		return report, nil
	} else if err != nil {
		return report, err
	}

	reg, err := s.Load()
	if err != nil {
		return report, err
	}
	known := make(map[string]bool, len(reg.Accounts))
	for _, account := range reg.Accounts {
		known[account.ID] = true
	}
	entries, err := os.ReadDir(s.AccountsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return report, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !unreferencedAccountFile(name, ".json", known) && !unreferencedAccountFile(name, ".installation_id", known) {
			continue
		}
		report.Snapshots = append(report.Snapshots, name)
		if dryRun {
			continue
		}
		if err := os.Remove(filepath.Join(s.AccountsDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return report, err
		}
	}
	if s.ProfilesDir != "" {
		if pEntries, err := os.ReadDir(s.ProfilesDir); err == nil {
			for _, entry := range pEntries {
				if !entry.IsDir() {
					continue
				}
				name := entry.Name()
				id := strings.TrimSuffix(name, "-isolated")
				if !strings.HasPrefix(id, "acct_") || validateID(id) != nil || known[id] {
					continue
				}
				report.Snapshots = append(report.Snapshots, filepath.Join("profiles", name))
				if dryRun {
					continue
				}
				if err := os.RemoveAll(filepath.Join(s.ProfilesDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return report, err
				}
			}
		}
	}
	return report, nil
}

type UpsertResult struct {
	Account Account
	Created bool
}

func AccountFromRaw(raw []byte) (Account, error) {
	af, err := codex.ParseAuthFile(raw)
	if err != nil {
		return Account{}, err
	}
	now := time.Now().UTC()
	authMethod := af.EffectiveAuthMode()
	fingerprint := af.Fingerprint()
	if af.IsAPIKey() {
		return Account{
			ID:          accountIDFor("", fingerprint, authMethod, ""),
			AuthMethod:  authMethod,
			KeyPreview:  af.KeyPreview(),
			PlanType:    "apikey",
			Fingerprint: fingerprint,
			AddedAt:     now,
			LastUsedAt:  now,
		}, nil
	}
	claims, _ := af.Claims()
	email := af.Email()
	accountID := af.AccountID()
	return Account{
		ID:          accountIDFor(claims.Subject, fingerprint, authMethod, accountID),
		Email:       email,
		Subject:     claims.Subject,
		AccountID:   accountID,
		OrgName:     af.OrgTitle(),
		PlanType:    af.PlanType(),
		AuthMethod:  authMethod,
		Fingerprint: fingerprint,
		AddedAt:     now,
		LastUsedAt:  now,
	}, nil
}

func (s *Store) Upsert(raw []byte, alias string, activate bool) (UpsertResult, error) {
	derived, err := AccountFromRaw(raw)
	if err != nil {
		return UpsertResult{}, err
	}
	if alias != "" {
		if err := ValidateAlias(alias); err != nil {
			return UpsertResult{}, err
		}
	}

	reg, err := s.Load()
	if err != nil {
		return UpsertResult{}, err
	}
	previousActive := reg.Active

	index := findAccountIndex(reg, derived.ID, derived.Subject, derived.Fingerprint, derived.Email, derived.AuthMethod, derived.AccountID)
	now := time.Now().UTC()
	created := index < 0
	if created {
		reg.Accounts = append(reg.Accounts, Account{
			ID:         derived.ID,
			AddedAt:    now,
			LastUsedAt: now,
		})
		index = len(reg.Accounts) - 1
	}
	account := &reg.Accounts[index]

	if alias != "" {
		for i := range reg.Accounts {
			if i == index {
				continue
			}
			if strings.EqualFold(reg.Accounts[i].Alias, alias) {
				return UpsertResult{}, fmt.Errorf("alias %q is already used by %s", alias, reg.Accounts[i].DisplayName())
			}
		}
		account.Alias = strings.TrimSpace(alias)
	}
	if derived.Email != "" {
		account.Email = derived.Email
	}
	if derived.Subject != "" {
		account.Subject = derived.Subject
	}
	if derived.AccountID != "" {
		account.AccountID = derived.AccountID
	}
	if derived.OrgName != "" {
		account.OrgName = derived.OrgName
	}
	if derived.PlanType != "" {
		account.PlanType = derived.PlanType
	}
	if derived.KeyPreview != "" {
		account.KeyPreview = derived.KeyPreview
	}
	if derived.AuthMethod != "" {
		account.AuthMethod = derived.AuthMethod
	}
	if derived.Fingerprint != "" {
		account.Fingerprint = derived.Fingerprint
	}
	account.LastUsedAt = now
	if account.AddedAt.IsZero() {
		account.AddedAt = now
	}
	if activate || reg.Active == "" {
		if previousActive != "" && previousActive != account.ID {
			reg.Previous = previousActive
		}
		if reg.Previous == account.ID {
			reg.Previous = ""
		}
		reg.Active = account.ID
	}

	if err := s.SaveToken(account.ID, raw); err != nil {
		return UpsertResult{}, err
	}
	if err := s.Save(reg); err != nil {
		return UpsertResult{}, err
	}
	return UpsertResult{Account: *account, Created: created}, nil
}

func (r *Registry) Match(raw []byte) (*Account, error) {
	derived, err := AccountFromRaw(raw)
	if err != nil {
		return nil, err
	}
	index := findAccountIndex(r, derived.ID, derived.Subject, derived.Fingerprint, derived.Email, derived.AuthMethod, derived.AccountID)
	if index < 0 {
		return nil, nil
	}
	return &r.Accounts[index], nil
}

func (a Account) SameScope(authMethod, accountID string) bool {
	aAPI := strings.EqualFold(strings.TrimSpace(a.AuthMethod), codex.AuthModeAPIKey)
	inAPI := strings.EqualFold(strings.TrimSpace(authMethod), codex.AuthModeAPIKey)
	if aAPI != inAPI {
		return false
	}
	if aAPI {
		return true
	}
	inAcc := strings.TrimSpace(accountID)
	aAcc := strings.TrimSpace(a.AccountID)
	if inAcc != "" && aAcc != "" {
		return strings.EqualFold(aAcc, inAcc)
	}
	return inAcc == aAcc
}

func (r *Registry) ActiveAccount() *Account {
	if r.Active == "" {
		return nil
	}
	for i := range r.Accounts {
		if r.Accounts[i].ID == r.Active {
			return &r.Accounts[i]
		}
	}
	return nil
}

func (r *Registry) SortAccounts() {
	sort.SliceStable(r.Accounts, func(i, j int) bool {
		a, b := r.Accounts[i], r.Accounts[j]
		aActive := a.ID == r.Active
		bActive := b.ID == r.Active
		if aActive != bActive {
			return aActive
		}
		ae, be := strings.ToLower(a.Email), strings.ToLower(b.Email)
		if ae != be {
			if ae == "" {
				return false
			}
			if be == "" {
				return true
			}
			return ae < be
		}
		if a.Alias != b.Alias {
			return strings.ToLower(a.Alias) < strings.ToLower(b.Alias)
		}
		return a.ID < b.ID
	})
}

func (r *Registry) FindByID(id string) *Account {
	for i := range r.Accounts {
		if r.Accounts[i].ID == id {
			return &r.Accounts[i]
		}
	}
	return nil
}

func (r *Registry) Resolve(query string) []Account {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil
	}
	if n, err := strconv.Atoi(query); err == nil {
		if n >= 1 && n <= len(r.Accounts) {
			return []Account{r.Accounts[n-1]}
		}
		return nil
	}

	for _, account := range r.Accounts {
		if strings.EqualFold(account.ID, query) {
			return []Account{account}
		}
	}

	for _, account := range r.Accounts {
		if account.Alias != "" && strings.EqualFold(account.Alias, query) {
			return []Account{account}
		}
	}

	var exactWorkspace []Account
	for _, account := range r.Accounts {
		if account.AccountID != "" && strings.EqualFold(account.AccountID, query) {
			exactWorkspace = append(exactWorkspace, account)
		}
	}
	if len(exactWorkspace) > 0 {
		return dedupe(exactWorkspace)
	}

	var exactEmail []Account
	for _, account := range r.Accounts {
		if account.Email != "" && strings.EqualFold(account.Email, query) {
			exactEmail = append(exactEmail, account)
		}
	}
	if len(exactEmail) > 0 {
		return dedupe(exactEmail)
	}

	lower := strings.ToLower(query)
	var idPrefix []Account
	for _, account := range r.Accounts {
		if strings.HasPrefix(strings.ToLower(account.ID), lower) {
			idPrefix = append(idPrefix, account)
		}
	}
	if len(idPrefix) > 0 {
		return dedupe(idPrefix)
	}

	var partial []Account
	for _, account := range r.Accounts {
		if strings.Contains(strings.ToLower(account.Email), lower) ||
			strings.Contains(strings.ToLower(account.Alias), lower) ||
			strings.Contains(strings.ToLower(account.OrgName), lower) ||
			strings.Contains(strings.ToLower(account.AccountID), lower) ||
			strings.Contains(strings.ToLower(account.KeyPreview), lower) ||
			strings.Contains(strings.ToLower(account.ID), lower) {
			partial = append(partial, account)
		}
	}
	return dedupe(partial)
}

func (r *Registry) SetAlias(id, alias string) error {
	alias = strings.TrimSpace(alias)
	if err := ValidateAlias(alias); err != nil {
		return err
	}
	index := -1
	for i := range r.Accounts {
		if r.Accounts[i].ID == id {
			index = i
		} else if strings.EqualFold(r.Accounts[i].Alias, alias) {
			return fmt.Errorf("alias %q is already used by %s", alias, r.Accounts[i].DisplayName())
		}
	}
	if index < 0 {
		return fmt.Errorf("account %s not found", id)
	}
	r.Accounts[index].Alias = alias
	return nil
}

func (r *Registry) ClearAlias(id string) error {
	for i := range r.Accounts {
		if r.Accounts[i].ID == id {
			r.Accounts[i].Alias = ""
			return nil
		}
	}
	return fmt.Errorf("account %s not found", id)
}

func (r *Registry) Remove(id string) bool {
	for i := range r.Accounts {
		if r.Accounts[i].ID == id {
			r.Accounts = append(r.Accounts[:i], r.Accounts[i+1:]...)
			if r.Active == id {
				r.Active = ""
			}
			if r.Previous == id {
				r.Previous = ""
			}
			return true
		}
	}
	return false
}

var aliasPattern = regexp.MustCompile(`^[^\s]+$`)

func ValidateAlias(alias string) error {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return errors.New("alias cannot be empty")
	}
	if len(alias) > 32 {
		return errors.New("alias cannot be longer than 32 characters")
	}
	if _, err := strconv.Atoi(alias); err == nil {
		return errors.New("alias cannot be a number; numbers select rows in list output")
	}
	if strings.HasPrefix(alias, "-") {
		return errors.New("alias cannot start with '-'")
	}
	if !aliasPattern.MatchString(alias) {
		return errors.New("alias cannot contain whitespace")
	}
	return nil
}

func accountIDFor(subject, fingerprint, authMethod, accountID string) string {
	var key string
	switch {
	case strings.EqualFold(strings.TrimSpace(authMethod), codex.AuthModeAPIKey):
		key = "apikey:" + fingerprint
	case subject != "" && strings.TrimSpace(accountID) != "":
		key = subject + ":ws:" + strings.ToLower(strings.TrimSpace(accountID))
	case subject != "":
		key = subject
	case fingerprint != "":
		key = fingerprint
	default:
		key = time.Now().String()
	}
	sum := sha256.Sum256([]byte(key))
	return "acct_" + hex.EncodeToString(sum[:])[:10]
}

func findAccountIndex(reg *Registry, id, subject, fingerprint, email, authMethod, accountID string) int {
	for i := range reg.Accounts {
		if reg.Accounts[i].ID == id {
			return i
		}
	}
	if strings.EqualFold(strings.TrimSpace(authMethod), codex.AuthModeAPIKey) {
		if fingerprint != "" {
			for i := range reg.Accounts {
				if reg.Accounts[i].Fingerprint == fingerprint && reg.Accounts[i].SameScope(authMethod, "") {
					return i
				}
			}
		}
		return -1
	}
	if subject != "" {
		for i := range reg.Accounts {
			if reg.Accounts[i].Subject == subject && reg.Accounts[i].SameScope(authMethod, accountID) {
				return i
			}
		}
	}
	if fingerprint != "" {
		for i := range reg.Accounts {
			if reg.Accounts[i].Fingerprint == fingerprint && reg.Accounts[i].SameScope(authMethod, accountID) {
				return i
			}
		}
	}
	if email != "" {
		match := -1
		for i := range reg.Accounts {
			account := reg.Accounts[i]
			if !strings.EqualFold(account.Email, email) || !account.SameScope(authMethod, accountID) {
				continue
			}
			if subject != "" && account.Subject != "" && account.Subject != subject {
				continue
			}
			if match >= 0 {
				return -1
			}
			match = i
		}
		return match
	}
	return -1
}

func unreferencedAccountFile(name, suffix string, known map[string]bool) bool {
	if !strings.HasSuffix(name, suffix) {
		return false
	}
	id := strings.TrimSuffix(name, suffix)
	if !strings.HasPrefix(id, "acct_") || validateID(id) != nil || known[id] {
		return false
	}
	return true
}

func validateID(id string) error {
	if id == "" {
		return errors.New("empty account id")
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return fmt.Errorf("invalid account id %q", id)
	}
	return nil
}

func dedupe(accounts []Account) []Account {
	seen := make(map[string]bool, len(accounts))
	result := make([]Account, 0, len(accounts))
	for _, account := range accounts {
		if seen[account.ID] {
			continue
		}
		seen[account.ID] = true
		result = append(result, account)
	}
	return result
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return os.Chmod(path, mode)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
