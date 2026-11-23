package engine_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gateway/internal/engine"
)

func TestWriteFalsePositiveSHA256(t *testing.T) {
	dbDir := t.TempDir()
	hashA := "A3F0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABC"
	lowerA := strings.ToLower(hashA)
	hashB := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	outPath, err := engine.WriteFalsePositiveSHA256(dbDir, hashA, 4096, "Doc.FalsePositive.2026")
	if err != nil {
		t.Fatalf("WriteFalsePositiveSHA256(first) failed: %v", err)
	}
	wantPath := filepath.Join(dbDir, "scangate-allow.fp")
	if outPath != wantPath {
		t.Fatalf("outPath = %q, want %q", outPath, wantPath)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", outPath, err)
	}
	wantLineA := lowerA + ":4096:Doc.FalsePositive.2026"
	if string(raw) != wantLineA+"\n" {
		t.Fatalf("fp content = %q, want %q", string(raw), wantLineA+"\n")
	}

	// Idempotent repeat with same entry (including lowercase hash) must not duplicate the line.
	if _, err := engine.WriteFalsePositiveSHA256(dbDir, lowerA, 4096, "Doc.FalsePositive.2026"); err != nil {
		t.Fatalf("WriteFalsePositiveSHA256(idempotent) failed: %v", err)
	}
	rawAfterRepeat, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after idempotent call: %v", err)
	}
	if string(rawAfterRepeat) != wantLineA+"\n" {
		t.Fatalf("idempotent call altered content: %q", string(rawAfterRepeat))
	}

	// Conflicting rule label for an existing hash:size must be rejected as a duplicate.
	if _, err := engine.WriteFalsePositiveSHA256(dbDir, lowerA, 4096, "Doc.OtherName"); err == nil {
		t.Fatalf("WriteFalsePositiveSHA256 accepted conflicting duplicate hash:size")
	}

	// Appending a second distinct entry preserves existing entries.
	if _, err := engine.WriteFalsePositiveSHA256(dbDir, hashB, 1024, "Doc.SecondEntry"); err != nil {
		t.Fatalf("WriteFalsePositiveSHA256(second) failed: %v", err)
	}
	rawTwo, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after second entry: %v", err)
	}
	wantTwo := wantLineA + "\n" + hashB + ":1024:Doc.SecondEntry\n"
	if string(rawTwo) != wantTwo {
		t.Fatalf("fp content after second entry = %q, want %q", string(rawTwo), wantTwo)
	}

	invalidCases := []struct {
		name  string
		dir   string
		hash  string
		size  int64
		label string
	}{
		{name: "empty_dir", dir: "", hash: lowerA, size: 100, label: "Valid.Rule"},
		{name: "missing_dir", dir: filepath.Join(dbDir, "missing"), hash: lowerA, size: 100, label: "Valid.Rule"},
		{name: "short_hash", dir: dbDir, hash: "abcd", size: 100, label: "Valid.Rule"},
		{name: "long_hash", dir: dbDir, hash: lowerA + "00", size: 100, label: "Valid.Rule"},
		{name: "non_hex_hash", dir: dbDir, hash: strings.Repeat("g", 64), size: 100, label: "Valid.Rule"},
		{name: "newline_in_hash", dir: dbDir, hash: lowerA[:63] + "\n", size: 100, label: "Valid.Rule"},
		{name: "zero_size", dir: dbDir, hash: hashB, size: 0, label: "Valid.Rule"},
		{name: "negative_size", dir: dbDir, hash: hashB, size: -5, label: "Valid.Rule"},
		{name: "empty_label", dir: dbDir, hash: hashB, size: 100, label: ""},
		{name: "dot_label", dir: dbDir, hash: hashB, size: 100, label: "."},
		{name: "traversal_label", dir: dbDir, hash: hashB, size: 100, label: "../escape"},
		{name: "slash_label", dir: dbDir, hash: hashB, size: 100, label: "dir/rule"},
		{name: "backslash_label", dir: dbDir, hash: hashB, size: 100, label: `dir\rule`},
		{name: "colon_label", dir: dbDir, hash: hashB, size: 100, label: "bad:rule"},
		{name: "newline_label", dir: dbDir, hash: hashB, size: 100, label: "bad\nrule"},
		{name: "cr_label", dir: dbDir, hash: hashB, size: 100, label: "bad\rrule"},
		{name: "nul_label", dir: dbDir, hash: hashB, size: 100, label: "bad\x00rule"},
		{name: "space_label", dir: dbDir, hash: hashB, size: 100, label: "bad rule"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := engine.WriteFalsePositiveSHA256(tc.dir, tc.hash, tc.size, tc.label); err == nil {
				t.Errorf("WriteFalsePositiveSHA256(%s) succeeded, want validation error", tc.name)
			}
		})
	}

	// Symlink confinement via os.OpenRoot must refuse writing through a symlinked .fp file.
	symDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "protected.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-intact"), 0o600); err != nil {
		t.Fatalf("write outsideFile: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(symDir, "scangate-allow.fp")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := engine.WriteFalsePositiveSHA256(symDir, lowerA, 512, "Valid.Rule"); err == nil {
		t.Fatalf("WriteFalsePositiveSHA256 wrote through symlinked scangate-allow.fp")
	}
	gotOutside, err := os.ReadFile(outsideFile)
	if err != nil || string(gotOutside) != "keep-intact" {
		t.Fatalf("outsideFile altered through symlink: got=%q err=%v", gotOutside, err)
	}
}
