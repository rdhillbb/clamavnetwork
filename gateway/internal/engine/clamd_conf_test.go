package engine_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const maxCapBytes int64 = 100 * 1024 * 1024

func TestHardenedClamdConfigExample(t *testing.T) {
	confPath := filepath.Join("..", "..", "config", "clamd.conf.example")
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read %s: %v", confPath, err)
	}

	directives := make(map[string]string)
	for i, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		key := fields[0]
		val := ""
		if len(fields) > 1 {
			val = strings.Join(fields[1:], " ")
		}
		if _, exists := directives[key]; exists {
			t.Fatalf("line %d: duplicate directive %q in %s", i+1, key, confPath)
		}
		directives[key] = val
	}

	if _, hasExample := directives["Example"]; hasExample {
		t.Fatalf("clamd.conf.example must not leave uncommented Example directive")
	}
	if _, hasTCP := directives["TCPSocket"]; hasTCP {
		t.Fatalf("clamd.conf.example must use local Unix socket only, not TCPSocket")
	}

	wantExact := map[string]string{
		"LocalSocketMode":       "660",
		"FixStaleSocket":        "yes",
		"EnableShutdownCommand": "no",
		"FIPSCryptoHashLimits":  "yes",
		"FailIfCvdOlderThan":    "7",
		"AlertOLE2Macros":       "yes",
		"AlertEncrypted":        "yes",
		"AlertExceedsMax":       "yes",
	}
	for k, want := range wantExact {
		got, ok := directives[k]
		if !ok {
			t.Fatalf("missing required directive %q in %s", k, confPath)
		}
		if got != want {
			t.Fatalf("directive %q = %q, want %q", k, got, want)
		}
	}

	if strings.TrimSpace(directives["LocalSocket"]) == "" {
		t.Fatalf("LocalSocket must be configured with a non-empty path")
	}

	streamCap, err := parseClamdSize(directives["StreamMaxLength"])
	if err != nil {
		t.Fatalf("StreamMaxLength invalid (%q): %v", directives["StreamMaxLength"], err)
	}
	if streamCap <= 0 || streamCap > maxCapBytes {
		t.Fatalf("StreamMaxLength = %d bytes, want 0 < cap <= %d", streamCap, maxCapBytes)
	}

	fileCap, err := parseClamdSize(directives["MaxFileSize"])
	if err != nil {
		t.Fatalf("MaxFileSize invalid (%q): %v", directives["MaxFileSize"], err)
	}
	if fileCap <= 0 || fileCap > maxCapBytes {
		t.Fatalf("MaxFileSize = %d bytes, want 0 < cap <= %d", fileCap, maxCapBytes)
	}

	scanCap, err := parseClamdSize(directives["MaxScanSize"])
	if err != nil {
		t.Fatalf("MaxScanSize invalid (%q): %v", directives["MaxScanSize"], err)
	}
	if scanCap < fileCap {
		t.Fatalf("MaxScanSize = %d < MaxFileSize %d", scanCap, fileCap)
	}

	// Ensure size parser rejects malformed and over-cap strings (non-vacuous check).
	if _, err := parseClamdSize("badM"); err == nil {
		t.Fatalf("parseClamdSize accepted invalid size")
	}
	if n, err := parseClamdSize("101M"); err != nil || n <= maxCapBytes {
		t.Fatalf("parseClamdSize(101M) = (%d, %v), expected > %d", n, err, maxCapBytes)
	}
}

func parseClamdSize(s string) (int64, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, strconv.ErrSyntax
	}
	mult := int64(1)
	last := trimmed[len(trimmed)-1]
	switch last {
	case 'M', 'm':
		mult = 1024 * 1024
		trimmed = trimmed[:len(trimmed)-1]
	case 'K', 'k':
		mult = 1024
		trimmed = trimmed[:len(trimmed)-1]
	case 'G', 'g':
		mult = 1024 * 1024 * 1024
		trimmed = trimmed[:len(trimmed)-1]
	}
	n, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, err
	}
	return n * mult, nil
}
