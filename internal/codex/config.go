package codex

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type StoreMode string

const (
	StoreModeFile      StoreMode = "file"
	StoreModeKeyring   StoreMode = "keyring"
	StoreModeAuto      StoreMode = "auto"
	StoreModeEphemeral StoreMode = "ephemeral"
)

// ReadStoreMode reads top-level `cli_auth_credentials_store` from config.toml.
// Codex CLI defaults to "file" when unset.
func ReadStoreMode(configPath string) StoreMode {
	if strings.TrimSpace(configPath) == "" {
		return StoreModeFile
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return StoreModeFile
	}
	return parseStoreMode(raw)
}

func parseStoreMode(raw []byte) StoreMode {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Stop scanning top-level keys once a TOML table/array-of-tables starts.
		if strings.HasPrefix(line, "[") {
			break
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) != "cli_auth_credentials_store" {
			continue
		}
		val := strings.TrimSpace(v)
		val = strings.Trim(val, `"'`)
		switch strings.ToLower(val) {
		case string(StoreModeFile):
			return StoreModeFile
		case string(StoreModeKeyring):
			return StoreModeKeyring
		case string(StoreModeAuto):
			return StoreModeAuto
		case string(StoreModeEphemeral):
			return StoreModeEphemeral
		default:
			return StoreModeFile
		}
	}
	return StoreModeFile
}

// DefaultCodexHome resolves Codex CLI's home directory ($CODEX_HOME or ~/.codex).
func DefaultCodexHome() string {
	if dir := strings.TrimSpace(os.Getenv("CODEX_HOME")); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".codex"
	}
	return filepath.Join(home, ".codex")
}

// EnsureIsolatedConfig writes a minimal config.toml forcing file credential storage
// if config.toml does not exist yet in dir.
func EnsureIsolatedConfig(dir string) error {
	path := filepath.Join(dir, "config.toml")
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeFileAtomic(path, []byte("cli_auth_credentials_store = \"file\"\n"), 0o600)
}
