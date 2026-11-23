package engine

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	falsePositiveFilename   = "scangate-allow.fp"
	fpTempPrefix            = ".tmp-fp-"
	fpFileMode  os.FileMode = 0o644
	sha256HexLength         = 64
)

// WriteFalsePositiveSHA256 validates sha256Hex, sizeBytes, and ruleName and
// idempotently appends a canonical "<sha256>:<size>:<name>" entry to
// scangate-allow.fp inside dbDir using os.OpenRoot confinement.
func WriteFalsePositiveSHA256(dbDir, sha256Hex string, sizeBytes int64, ruleName string) (string, error) {
	trimmedDir := strings.TrimSpace(dbDir)
	if trimmedDir == "" {
		return "", errors.New("write false positive: dbDir must not be empty")
	}
	normalizedHash, err := normalizeSHA256Hex(sha256Hex)
	if err != nil {
		return "", fmt.Errorf("write false positive: %w", err)
	}
	if sizeBytes <= 0 {
		return "", fmt.Errorf("write false positive: sizeBytes must be positive, got %d", sizeBytes)
	}
	if err := validateFPRuleName(ruleName); err != nil {
		return "", fmt.Errorf("write false positive: %w", err)
	}

	root, err := os.OpenRoot(trimmedDir)
	if err != nil {
		return "", fmt.Errorf("write false positive: open dbDir %q: %w", trimmedDir, err)
	}
	defer root.Close()

	var existing []byte
	info, err := root.Lstat(falsePositiveFilename)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("write false positive: %q is not a regular file", falsePositiveFilename)
		}
		existing, err = root.ReadFile(falsePositiveFilename)
		if err != nil {
			return "", fmt.Errorf("write false positive: read %q: %w", falsePositiveFilename, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("write false positive: stat %q: %w", falsePositiveFilename, err)
	}

	entry := fmt.Sprintf("%s:%d:%s", normalizedHash, sizeBytes, ruleName)
	hashSizePrefix := fmt.Sprintf("%s:%d:", normalizedHash, sizeBytes)
	outPath := filepath.Join(trimmedDir, falsePositiveFilename)

	for _, rawLine := range strings.Split(string(existing), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			continue
		}
		if line == entry {
			return outPath, nil
		}
		if strings.HasPrefix(line, hashSizePrefix) {
			return "", fmt.Errorf("write false positive: duplicate entry for %s already exists", hashSizePrefix)
		}
	}

	var buf bytes.Buffer
	if len(existing) > 0 {
		buf.Write(existing)
		if existing[len(existing)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	buf.WriteString(entry)
	buf.WriteByte('\n')

	if err := writeFPFileAtomic(root, falsePositiveFilename, buf.Bytes()); err != nil {
		return "", fmt.Errorf("write false positive: write %q: %w", falsePositiveFilename, err)
	}
	return outPath, nil
}

func normalizeSHA256Hex(raw string) (string, error) {
	if len(raw) != sha256HexLength {
		return "", fmt.Errorf("sha256 must be %d hex characters, got %d", sha256HexLength, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return "", fmt.Errorf("sha256 contains non-hex character at index %d", i)
		}
	}
	return strings.ToLower(raw), nil
}

func validateFPRuleName(name string) error {
	if name == "" || name == "." || strings.Contains(name, "..") {
		return fmt.Errorf("invalid rule name %q", name)
	}
	if strings.ContainsAny(name, ":/\\") {
		return fmt.Errorf("rule name %q contains forbidden separator", name)
	}
	for _, r := range name {
		if r <= 0x20 || r >= 0x7f {
			return fmt.Errorf("rule name %q contains whitespace or control character", name)
		}
	}
	return nil
}

func writeFPFileAtomic(root *os.Root, targetName string, data []byte) error {
	tmpName := fpTempPrefix + rand.Text()
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fpFileMode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(fpFileMode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, targetName); err != nil {
		return err
	}
	cleanup = false
	return nil
}
