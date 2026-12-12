package codex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/szxypi/codex-auth/internal/backup"
	keyring "github.com/zalando/go-keyring"
)

const (
	KeyringService = "Codex Auth"

	keyringTimeout = 5 * time.Second
)

var (
	ErrNoCredentials = errors.New("no Codex credentials found")
	ErrBackup        = errors.New("credential backup failed")
)

// Storage reads and writes the active credential used by Codex CLI.
// Depending on config.toml's `cli_auth_credentials_store` ("file" by default,
// or "keyring" / "auto"), Codex uses $CODEX_HOME/auth.json and/or the OS keyring
// under service "Codex Auth" and key "cli|<sha256(canonical(CODEX_HOME))[:16]>".
type Storage struct {
	CodexHome  string
	ConfigPath string
	FilePath   string
	Service    string
	User       string
	Mode       StoreMode
	NoKeyring  bool
	Backup     *backup.Store
}

func DefaultStorage() *Storage {
	codexHome := DefaultCodexHome()
	tokenFile := filepath.Join(codexHome, "auth.json")
	if override := strings.TrimSpace(os.Getenv("CODEX_AUTH_TOKEN_FILE")); override != "" {
		tokenFile = override
		codexHome = filepath.Dir(override)
	}
	configPath := filepath.Join(codexHome, "config.toml")
	mode := ReadStoreMode(configPath)
	noKeyring := os.Getenv("CODEX_AUTH_STORAGE") == "file"
	if noKeyring {
		mode = StoreModeFile
	}
	return &Storage{
		CodexHome:  codexHome,
		ConfigPath: configPath,
		FilePath:   tokenFile,
		Service:    KeyringService,
		User:       KeyringAccountKey(codexHome),
		Mode:       mode,
		NoKeyring:  noKeyring,
	}
}

// KeyringAccountKey matches Codex CLI's keyring username:
// "cli|" + first 16 hex chars of SHA-256 over canonicalized CODEX_HOME.
func KeyringAccountKey(codexHome string) string {
	canonical := codexHome
	if resolved, err := filepath.EvalSymlinks(codexHome); err == nil {
		canonical = resolved
	} else if abs, err := filepath.Abs(codexHome); err == nil {
		canonical = abs
	}
	sum := sha256.Sum256([]byte(canonical))
	return "cli|" + hex.EncodeToString(sum[:])[:16]
}

type Source string

const (
	SourceKeyring Source = "keyring"
	SourceFile    Source = "file"
)

type ReadResult struct {
	Raw    []byte
	Source Source
}

func (s *Storage) effectiveMode() StoreMode {
	if s.NoKeyring {
		return StoreModeFile
	}
	if s.Mode == "" {
		return StoreModeFile
	}
	return s.Mode
}

func (s *Storage) usesKeyring() bool {
	mode := s.effectiveMode()
	return (mode == StoreModeKeyring || mode == StoreModeAuto) && s.KeyringAvailable()
}

func (s *Storage) Read() (ReadResult, error) {
	mode := s.effectiveMode()
	if mode == StoreModeKeyring || mode == StoreModeAuto {
		keyringRaw, keyringErr := s.readKeyring()
		if keyringErr == nil {
			if _, err := ParseAuthFile(keyringRaw); err == nil {
				return ReadResult{Raw: keyringRaw, Source: SourceKeyring}, nil
			} else {
				keyringErr = fmt.Errorf("keyring credential is invalid: %w", err)
			}
		}
		if mode == StoreModeKeyring {
			if errors.Is(keyringErr, ErrNoCredentials) {
				return ReadResult{}, ErrNoCredentials
			}
			return ReadResult{}, fmt.Errorf("read keyring credentials: %w", keyringErr)
		}
		// auto falls back to file
		fileRaw, fileErr := s.readFile()
		if fileErr == nil {
			if _, err := ParseAuthFile(fileRaw); err == nil {
				return ReadResult{Raw: fileRaw, Source: SourceFile}, nil
			} else {
				fileErr = fmt.Errorf("file credential is invalid: %w", err)
			}
		}
		if errors.Is(keyringErr, ErrNoCredentials) && errors.Is(fileErr, ErrNoCredentials) {
			return ReadResult{}, ErrNoCredentials
		}
		if keyringErr == nil || fileErr == nil {
			return ReadResult{}, fmt.Errorf("%w: credential stores are unreadable", ErrNoCredentials)
		}
		return ReadResult{}, fmt.Errorf("read credentials: keyring: %v; file: %v", keyringErr, fileErr)
	}

	fileRaw, fileErr := s.readFile()
	if fileErr != nil {
		return ReadResult{}, fileErr
	}
	if _, err := ParseAuthFile(fileRaw); err != nil {
		return ReadResult{}, fmt.Errorf("file credential is invalid: %w", err)
	}
	return ReadResult{Raw: fileRaw, Source: SourceFile}, nil
}

// ReadBoth returns both stores without choosing one.
func (s *Storage) ReadBoth() (keyringRaw, fileRaw []byte, keyringErr, fileErr error) {
	if s.usesKeyring() {
		keyringRaw, keyringErr = s.readKeyring()
	} else {
		keyringErr = ErrNoCredentials
	}
	fileRaw, fileErr = s.readFile()
	return
}

type WriteReport struct {
	Written []Source
	Errors  []error
}

func (r WriteReport) OK() bool { return len(r.Written) > 0 }

func (r WriteReport) Error() error {
	if len(r.Errors) == 0 {
		return nil
	}
	return errors.Join(r.Errors...)
}

func (s *Storage) Write(raw []byte) WriteReport {
	if _, err := ParseAuthFile(raw); err != nil {
		return WriteReport{Errors: []error{err}}
	}
	if err := s.snapshotCurrentExcept(raw); err != nil {
		return WriteReport{Errors: []error{fmt.Errorf("%w: %v", ErrBackup, err)}}
	}
	var report WriteReport
	mode := s.effectiveMode()
	writeKeyring := mode == StoreModeKeyring || mode == StoreModeAuto
	writeFile := mode != StoreModeKeyring

	if writeKeyring && s.KeyringAvailable() {
		if err := s.writeKeyring(raw); err != nil {
			report.Errors = append(report.Errors, fmt.Errorf("keyring: %w", err))
		} else {
			report.Written = append(report.Written, SourceKeyring)
		}
	} else if mode == StoreModeKeyring && !s.KeyringAvailable() {
		report.Errors = append(report.Errors, errors.New("keyring mode configured but OS keyring is unavailable"))
	}

	if writeFile || (mode == StoreModeKeyring && len(report.Written) == 0) {
		if err := writeFileAtomic(s.FilePath, raw, 0o600); err != nil {
			report.Errors = append(report.Errors, fmt.Errorf("file: %w", err))
		} else {
			report.Written = append(report.Written, SourceFile)
		}
	}
	return report
}

func (s *Storage) SnapshotCurrent() error {
	return s.snapshotCurrentExcept(nil)
}

func (s *Storage) snapshotCurrentExcept(newRaw []byte) error {
	if s.Backup == nil {
		return nil
	}
	keyringRaw, fileRaw, _, _ := s.ReadBoth()
	for _, current := range [][]byte{keyringRaw, fileRaw} {
		if len(current) == 0 || (newRaw != nil && bytes.Equal(current, newRaw)) {
			continue
		}
		if _, err := ParseAuthFile(current); err != nil {
			continue
		}
		if err := s.Backup.Snapshot(backup.Active, current); err != nil {
			return err
		}
	}
	return nil
}

func (s *Storage) Delete() error {
	if err := s.snapshotCurrentExcept(nil); err != nil {
		return fmt.Errorf("%w: %v", ErrBackup, err)
	}
	var errs []error
	if s.usesKeyring() {
		if err := s.deleteKeyring(); err != nil && !errors.Is(err, ErrNoCredentials) {
			errs = append(errs, fmt.Errorf("keyring: %w", err))
		}
	}
	if err := os.Remove(s.FilePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("file: %w", err))
	}
	return errors.Join(errs...)
}

func (s *Storage) KeyringAvailable() bool {
	if s.NoKeyring {
		return false
	}
	if runtime.GOOS == "linux" && os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" && os.Getenv("XDG_RUNTIME_DIR") == "" {
		return false
	}
	return true
}

func (s *Storage) InstallationFile() string {
	if s == nil {
		return ""
	}
	return InstallationIDPath(s.CodexHome)
}

func (s *Storage) readKeyring() ([]byte, error) {
	if !s.KeyringAvailable() {
		return nil, ErrNoCredentials
	}
	value, err := keyringGet(s.Service, s.User)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil, ErrNoCredentials
		}
		return nil, err
	}
	return []byte(value), nil
}

func (s *Storage) writeKeyring(raw []byte) error {
	if !s.KeyringAvailable() {
		return errors.New("OS keyring unavailable")
	}
	return keyringSet(s.Service, s.User, string(raw))
}

func (s *Storage) deleteKeyring() error {
	if !s.KeyringAvailable() {
		return ErrNoCredentials
	}
	err := keyringDelete(s.Service, s.User)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNoCredentials
	}
	return err
}

func (s *Storage) readFile() ([]byte, error) {
	raw, err := os.ReadFile(s.FilePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCredentials
	}
	return raw, err
}

type keyringResult struct {
	value string
	err   error
}

func keyringGet(service, user string) (string, error) {
	ch := make(chan keyringResult, 1)
	go func() {
		value, err := keyring.Get(service, user)
		ch <- keyringResult{value: value, err: err}
	}()
	select {
	case result := <-ch:
		return result.value, result.err
	case <-time.After(keyringTimeout):
		return "", errors.New("OS keyring timed out")
	}
}

func keyringSet(service, user, secret string) error {
	ch := make(chan error, 1)
	go func() { ch <- keyring.Set(service, user, secret) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(keyringTimeout):
		return errors.New("OS keyring timed out")
	}
}

func keyringDelete(service, user string) error {
	ch := make(chan error, 1)
	go func() { ch <- keyring.Delete(service, user) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(keyringTimeout):
		return errors.New("OS keyring timed out")
	}
}

// WriteFileAtomic creates or replaces path with data and mode using a temp file and rename.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomic(path, data, mode)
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
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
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
