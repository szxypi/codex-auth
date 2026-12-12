package codex

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const InstallationIDFile = "installation_id"

var ErrInvalidInstallationID = errors.New("invalid installation_id")

// NormalizeInstallationID validates and lowercases a UUID-formatted installation id.
func NormalizeInstallationID(value string) string {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if !isUUID(trimmed) {
		return ""
	}
	return trimmed
}

func NewInstallationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate installation id: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

func ReadInstallationID(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	normalized := NormalizeInstallationID(string(raw))
	if normalized == "" {
		return "", ErrInvalidInstallationID
	}
	return normalized, nil
}

func WriteInstallationID(path, value string) error {
	normalized := NormalizeInstallationID(value)
	if normalized == "" {
		return ErrInvalidInstallationID
	}
	return writeFileAtomic(path, []byte(normalized), 0o600)
}

func InstallationIDPath(codexHome string) string {
	if strings.TrimSpace(codexHome) == "" {
		return ""
	}
	return filepath.Join(codexHome, InstallationIDFile)
}

func isUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	return true
}
