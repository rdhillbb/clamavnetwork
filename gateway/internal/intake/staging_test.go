package intake

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"gateway/internal/model"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestStagingConfinementAndSpecialFiles(t *testing.T) {
	base := t.TempDir()
	stagingRoot := filepath.Join(base, "staging")
	outsideDir := filepath.Join(base, "outside")
	siblingPrefixDir := filepath.Join(base, "staging-sibling")
	tempDir := filepath.Join(base, "tmp")

	if err := os.MkdirAll(stagingRoot, 0o755); err != nil {
		t.Fatalf("mkdir stagingRoot: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}
	if err := os.MkdirAll(siblingPrefixDir, 0o755); err != nil {
		t.Fatalf("mkdir siblingPrefixDir: %v", err)
	}

	pdfBytes := []byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\n")
	pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00}
	outsideSecret := []byte("outside-cui-secret")

	validPDFPath := filepath.Join(stagingRoot, "valid.pdf")
	nestedPNGPath := filepath.Join(stagingRoot, "sub", "nested.png")
	outsideFilePath := filepath.Join(outsideDir, "secret.txt")
	siblingEvilPath := filepath.Join(siblingPrefixDir, "evil.pdf")

	writeTestFile(t, validPDFPath, pdfBytes)
	writeTestFile(t, nestedPNGPath, pngBytes)
	writeTestFile(t, outsideFilePath, outsideSecret)
	writeTestFile(t, siblingEvilPath, pdfBytes)

	t.Run("valid_single_file_and_cleanup", func(t *testing.T) {
		staged, failures, err := StageFromPath(stagingRoot, validPDFPath, tempDir)
		if err != nil {
			t.Fatalf("StageFromPath valid file unexpected error: %v", err)
		}
		if len(failures) != 0 {
			t.Fatalf("expected 0 failures, got %+v", failures)
		}
		if len(staged) != 1 {
			t.Fatalf("expected 1 staged file, got %d", len(staged))
		}
		sf := staged[0]
		if sf.RelPath != "valid.pdf" {
			t.Fatalf("RelPath = %q, want %q", sf.RelPath, "valid.pdf")
		}
		if sf.SizeBytes != int64(len(pdfBytes)) {
			t.Fatalf("SizeBytes = %d, want %d", sf.SizeBytes, len(pdfBytes))
		}
		if sf.OriginalSHA256 != sha256Hex(pdfBytes) {
			t.Fatalf("OriginalSHA256 = %q, want %q", sf.OriginalSHA256, sha256Hex(pdfBytes))
		}
		gotBytes, err := os.ReadFile(sf.TempPath)
		if err != nil {
			t.Fatalf("read staged temp file: %v", err)
		}
		if !bytes.Equal(gotBytes, pdfBytes) {
			t.Fatalf("staged bytes mismatch")
		}
		sf.Cleanup()
		if _, err := os.Stat(sf.TempPath); !os.IsNotExist(err) {
			t.Fatalf("expected temp file %s to be removed after Cleanup, stat err=%v", sf.TempPath, err)
		}
	})

	t.Run("valid_relative_path_inside_root", func(t *testing.T) {
		staged, failures, err := StageFromPath(stagingRoot, "sub/nested.png", tempDir)
		if err != nil {
			t.Fatalf("StageFromPath relative path unexpected error: %v", err)
		}
		if len(failures) != 0 || len(staged) != 1 {
			t.Fatalf("unexpected result: staged=%d failures=%d", len(staged), len(failures))
		}
		defer staged[0].Cleanup()
		if staged[0].RelPath != "sub/nested.png" {
			t.Fatalf("RelPath = %q, want %q", staged[0].RelPath, "sub/nested.png")
		}
		if staged[0].OriginalSHA256 != sha256Hex(pngBytes) {
			t.Fatalf("OriginalSHA256 mismatch")
		}
	})

	t.Run("reject_parent_traversal", func(t *testing.T) {
		traversalInputs := []string{
			"../outside/secret.txt",
			filepath.Join(stagingRoot, "..", "outside", "secret.txt"),
			stagingRoot + "/../outside/secret.txt",
			stagingRoot + "/sub/../../staging/valid.pdf",
		}
		for _, raw := range traversalInputs {
			staged, failures, err := StageFromPath(stagingRoot, raw, tempDir)
			var rej ErrPathRejected
			if !errors.As(err, &rej) {
				t.Fatalf("input %q: expected ErrPathRejected, got err=%v staged=%d failures=%d", raw, err, len(staged), len(failures))
			}
			if len(staged) != 0 {
				t.Fatalf("input %q: expected 0 staged files on rejection", raw)
			}
		}
	})

	t.Run("reject_sibling_prefix_escape", func(t *testing.T) {
		_, _, err := StageFromPath(stagingRoot, siblingEvilPath, tempDir)
		var rej ErrPathRejected
		if !errors.As(err, &rej) {
			t.Fatalf("expected ErrPathRejected for sibling prefix dir, got %v", err)
		}
	})

	t.Run("reject_outside_file_and_dir_symlinks", func(t *testing.T) {
		fileLink := filepath.Join(stagingRoot, "escape_file.pdf")
		if err := os.Symlink(outsideFilePath, fileLink); err != nil {
			t.Fatalf("symlink file: %v", err)
		}
		dirLink := filepath.Join(stagingRoot, "escape_dir")
		if err := os.Symlink(outsideDir, dirLink); err != nil {
			t.Fatalf("symlink dir: %v", err)
		}
		insideLink := filepath.Join(stagingRoot, "inside_link.pdf")
		if err := os.Symlink(validPDFPath, insideLink); err != nil {
			t.Fatalf("symlink inside: %v", err)
		}

		for _, p := range []string{fileLink, dirLink, filepath.Join(dirLink, "secret.txt"), insideLink} {
			staged, _, err := StageFromPath(stagingRoot, p, tempDir)
			var rej ErrPathRejected
			if !errors.As(err, &rej) {
				t.Fatalf("path %q: expected ErrPathRejected, got err=%v staged=%d", p, err, len(staged))
			}
		}
	})

	t.Run("reject_fifo_special_file", func(t *testing.T) {
		fifoPath := filepath.Join(stagingRoot, "blocked.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		staged, _, err := StageFromPath(stagingRoot, fifoPath, tempDir)
		var rej ErrPathRejected
		if !errors.As(err, &rej) {
			t.Fatalf("expected ErrPathRejected for FIFO, got err=%v staged=%d", err, len(staged))
		}
	})

	t.Run("directory_continues_past_bad_siblings", func(t *testing.T) {
		mixDir := filepath.Join(stagingRoot, "mix")
		writeTestFile(t, filepath.Join(mixDir, "a_good.pdf"), pdfBytes)
		writeTestFile(t, filepath.Join(mixDir, "nested", "e_good.png"), pngBytes)
		if err := os.Symlink(outsideFilePath, filepath.Join(mixDir, "b_escape.pdf")); err != nil {
			t.Fatalf("symlink escape: %v", err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(mixDir, "d_escape_dir")); err != nil {
			t.Fatalf("symlink escape dir: %v", err)
		}
		if err := syscall.Mkfifo(filepath.Join(mixDir, "c_pipe.fifo"), 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}

		staged, failures, err := StageFromPath(stagingRoot, mixDir, tempDir)
		if err != nil {
			t.Fatalf("StageFromPath directory unexpected top-level error: %v", err)
		}
		defer cleanupAll(staged)

		if len(staged) != 2 {
			t.Fatalf("expected 2 valid staged siblings, got %d (failures=%+v)", len(staged), failures)
		}
		if len(failures) != 3 {
			t.Fatalf("expected 3 path failures, got %d (%+v)", len(failures), failures)
		}
		for _, fail := range failures {
			if fail.Reason != model.ReasonPathRejected {
				t.Fatalf("failure %s reason = %q, want %q", fail.Path, fail.Reason, model.ReasonPathRejected)
			}
			var rej ErrPathRejected
			if !errors.As(fail.Err, &rej) {
				t.Fatalf("failure %s err = %T (%v), want ErrPathRejected", fail.Path, fail.Err, fail.Err)
			}
		}
	})
}

func TestStagingSizeAndBatchCaps(t *testing.T) {
	base := t.TempDir()
	stagingRoot := filepath.Join(base, "staging")
	tempDir := filepath.Join(base, "tmp")
	if err := os.MkdirAll(stagingRoot, 0o755); err != nil {
		t.Fatalf("mkdir stagingRoot: %v", err)
	}

	t.Run("reader_exact_max_file_size_succeeds", func(t *testing.T) {
		sf, err := StageFromReader(io.LimitReader(zeroReader{}, MaxFileSize), tempDir, "exact-100m.pdf")
		if err != nil {
			t.Fatalf("StageFromReader exact 100 MiB failed: %v", err)
		}
		defer sf.Cleanup()
		if sf.SizeBytes != MaxFileSize {
			t.Fatalf("SizeBytes = %d, want %d", sf.SizeBytes, MaxFileSize)
		}
		if sf.RelPath != "exact-100m.pdf" {
			t.Fatalf("RelPath = %q, want %q", sf.RelPath, "exact-100m.pdf")
		}
		if len(sf.OriginalSHA256) != 64 {
			t.Fatalf("expected 64-char hex sha256, got %q", sf.OriginalSHA256)
		}
	})

	t.Run("reader_over_max_file_size_rejected_and_cleaned", func(t *testing.T) {
		isolatedTmp := t.TempDir()
		_, err := StageFromReader(io.LimitReader(zeroReader{}, MaxFileSize+1), isolatedTmp, "too-big.pdf")
		var over ErrOversize
		if !errors.As(err, &over) {
			t.Fatalf("expected ErrOversize, got %v", err)
		}
		entries, readErr := os.ReadDir(isolatedTmp)
		if readErr != nil {
			t.Fatalf("readdir isolatedTmp: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected 0 leftover temp files after oversize failure, got %d", len(entries))
		}
	})

	t.Run("directory_per_file_oversize_preserves_valid_siblings", func(t *testing.T) {
		dir := filepath.Join(stagingRoot, "per_file_cap")
		smallOne := filepath.Join(dir, "01_small.pdf")
		tooBig := filepath.Join(dir, "02_too_big.pdf")
		smallTwo := filepath.Join(dir, "03_small.pdf")

		writeTestFile(t, smallOne, []byte("%PDF-1.4\n1\n"))
		writeTestFile(t, smallTwo, []byte("%PDF-1.4\n2\n"))
		writeTestFile(t, tooBig, nil)
		if err := os.Truncate(tooBig, MaxFileSize+1); err != nil {
			t.Fatalf("truncate sparse file: %v", err)
		}

		staged, failures, err := StageFromPath(stagingRoot, dir, tempDir)
		if err != nil {
			t.Fatalf("StageFromPath unexpected error: %v", err)
		}
		defer cleanupAll(staged)

		if len(staged) != 2 {
			t.Fatalf("expected 2 valid staged files, got %d", len(staged))
		}
		if len(failures) != 1 {
			t.Fatalf("expected 1 oversize failure, got %d (%+v)", len(failures), failures)
		}
		if failures[0].Reason != model.ReasonOversize {
			t.Fatalf("failure reason = %q, want %q", failures[0].Reason, model.ReasonOversize)
		}
		var over ErrOversize
		if !errors.As(failures[0].Err, &over) {
			t.Fatalf("expected ErrOversize in PathFailure, got %T (%v)", failures[0].Err, failures[0].Err)
		}
	})

	t.Run("directory_100_file_batch_cap", func(t *testing.T) {
		dir := filepath.Join(stagingRoot, "count_cap")
		const totalFiles = MaxBatchFiles + 2
		for i := 0; i < totalFiles; i++ {
			name := fmt.Sprintf("doc-%03d.pdf", i)
			writeTestFile(t, filepath.Join(dir, name), []byte("%PDF-1.4\n"))
		}

		staged, failures, err := StageFromPath(stagingRoot, dir, tempDir)
		if err != nil {
			t.Fatalf("StageFromPath unexpected error: %v", err)
		}
		defer cleanupAll(staged)

		if len(staged) != MaxBatchFiles {
			t.Fatalf("staged count = %d, want %d", len(staged), MaxBatchFiles)
		}
		if len(failures) != totalFiles-MaxBatchFiles {
			t.Fatalf("failures count = %d, want %d", len(failures), totalFiles-MaxBatchFiles)
		}
		for _, f := range failures {
			if f.Reason != model.ReasonOversize {
				t.Fatalf("failure %s reason = %q, want %q", f.Path, f.Reason, model.ReasonOversize)
			}
		}
	})

	t.Run("directory_500mib_batch_byte_cap", func(t *testing.T) {
		dir := filepath.Join(stagingRoot, "byte_cap")
		const chunkSize int64 = 90 << 20 // 5 * 90 MiB = 450 MiB; 6th hits 540 MiB > 500 MiB
		for i := 0; i < 6; i++ {
			p := filepath.Join(dir, fmt.Sprintf("part-%02d.pdf", i))
			writeTestFile(t, p, nil)
			if err := os.Truncate(p, chunkSize); err != nil {
				t.Fatalf("truncate sparse batch file: %v", err)
			}
		}
		smallTail := filepath.Join(dir, "z_tail.pdf")
		writeTestFile(t, smallTail, []byte("%PDF-1.4\ntail\n"))

		staged, failures, err := StageFromPath(stagingRoot, dir, tempDir)
		if err != nil {
			t.Fatalf("StageFromPath unexpected error: %v", err)
		}
		defer cleanupAll(staged)

		if len(staged) != 6 {
			t.Fatalf("expected 6 staged files (5 x 90 MiB + tail), got %d", len(staged))
		}
		if len(failures) != 1 {
			t.Fatalf("expected 1 batch byte cap failure, got %d (%+v)", len(failures), failures)
		}
		if failures[0].Reason != model.ReasonOversize {
			t.Fatalf("failure reason = %q, want %q", failures[0].Reason, model.ReasonOversize)
		}
		var over ErrOversize
		if !errors.As(failures[0].Err, &over) {
			t.Fatalf("expected ErrOversize, got %T (%v)", failures[0].Err, failures[0].Err)
		}
	})
}

func TestStagingPinnedRootRejectsParentReplacement(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	rel := filepath.Join("parent", "file.pdf")
	original := []byte("%PDF-1.7 inside")
	writeTestFile(t, filepath.Join(realRoot, rel), original)
	writeTestFile(t, filepath.Join(outside, "file.pdf"), []byte("outside data"))
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Force the exact interleaving after canonical validation, before file open.
	if err := os.Rename(filepath.Join(realRoot, "parent"), filepath.Join(realRoot, "saved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(realRoot, "parent")); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	sf, err := stageRegularFile(root, filepath.Join(realRoot, rel), rel, tmp)
	if sf.Cleanup != nil {
		defer sf.Cleanup()
	}
	var rejected ErrPathRejected
	if !errors.As(err, &rejected) {
		t.Fatalf("parent replacement: got %v, want ErrPathRejected", err)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 0 {
		t.Fatalf("rejected input leaked files: %v, %v", entries, err)
	}

	// A replaced root pathname must not redirect directory traversal either.
	if err := os.Rename(realRoot, realRoot+"-saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, realRoot); err != nil {
		t.Fatal(err)
	}
	staged, failures, err := stageDirectory(root, realRoot, realRoot, tmp)
	defer cleanupAll(staged)
	if err != nil || len(staged) != 1 || len(failures) != 1 {
		t.Fatalf("pinned traversal: staged=%v failures=%v err=%v", staged, failures, err)
	}
	if staged[0].OriginalSHA256 != sha256Hex(original) || staged[0].RelPath != "saved/file.pdf" {
		t.Fatalf("root replacement redirected content: %+v", staged[0])
	}
	if failures[0].Reason != model.ReasonPathRejected {
		t.Fatalf("outside parent reason: %s", failures[0].Reason)
	}
}

func TestStagingReaderErrorCleansPartialCopy(t *testing.T) {
	tmp := t.TempDir()
	wantErr := errors.New("source read failed")
	_, err := StageFromReader(io.MultiReader(bytes.NewReader([]byte("partial")), failingReader{wantErr}), tmp, "partial.pdf")
	if !errors.Is(err, wantErr) {
		t.Fatalf("got %v, want original reader error", err)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 0 {
		t.Fatalf("partial copy leaked: %v, %v", entries, err)
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// lockedDirPerm makes a temp folder read-only so removing a staged copy inside it fails.
const lockedDirPerm = 0o500

func lockDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, lockedDirPerm); err != nil {
		t.Fatalf("lock %s: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, tempDirPerm); err != nil {
			t.Errorf("restore permissions on %s: %v", dir, err)
		}
	})
}

// lockingReader locks dir on its first Read, after the staged copy exists but before it is removed.
type lockingReader struct {
	t      *testing.T
	dir    string
	r      io.Reader
	locked bool
}

func (l *lockingReader) Read(p []byte) (int, error) {
	if !l.locked {
		lockDir(l.t, l.dir)
		l.locked = true
	}
	return l.r.Read(p)
}

func TestStagedFileCleanupReportsRemovalFailure(t *testing.T) {
	tmp := t.TempDir()
	sf, err := StageFromReader(bytes.NewReader([]byte("payload")), tmp, "doc.pdf")
	if err != nil {
		t.Fatalf("StageFromReader: %v", err)
	}
	lockDir(t, tmp)

	err = sf.Cleanup()
	var cleanupErr ErrCleanupFailed
	if !errors.As(err, &cleanupErr) {
		t.Fatalf("Cleanup in read-only folder = %T (%v), want ErrCleanupFailed", err, err)
	}
	if cleanupErr.Path != sf.TempPath || !strings.Contains(err.Error(), sf.TempPath) {
		t.Fatalf("cleanup error path = %q, text %q; want %q", cleanupErr.Path, err.Error(), sf.TempPath)
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("cleanup error does not unwrap to the removal cause: %v", err)
	}
	if _, statErr := os.Stat(sf.TempPath); statErr != nil {
		t.Fatalf("staged copy should remain after failed removal: %v", statErr)
	}

	if err := os.Chmod(tmp, tempDirPerm); err != nil {
		t.Fatalf("unlock %s: %v", tmp, err)
	}
	if err := os.Remove(sf.TempPath); err != nil {
		t.Fatalf("remove staged copy: %v", err)
	}
	if err := sf.Cleanup(); err != nil {
		t.Fatalf("Cleanup on already removed copy = %v, want nil", err)
	}
}

func TestStageFromReaderPartialCopyRemovalFailure(t *testing.T) {
	assertPartialCopyKept := func(t *testing.T, tmp string, err error) {
		t.Helper()
		var cleanupErr ErrCleanupFailed
		if !errors.As(err, &cleanupErr) {
			t.Fatalf("error = %T (%v), want ErrCleanupFailed joined in", err, err)
		}
		if !strings.Contains(err.Error(), cleanupErr.Path) {
			t.Fatalf("error text %q does not name the partial copy %q", err.Error(), cleanupErr.Path)
		}
		if !errors.Is(cleanupErr, os.ErrPermission) || !strings.Contains(err.Error(), cleanupErr.Error()) {
			t.Fatalf("error = %v, want the partial-copy removal failure and its permission cause", err)
		}
		entries, readErr := os.ReadDir(tmp)
		if readErr != nil || len(entries) != 1 || filepath.Join(tmp, entries[0].Name()) != cleanupErr.Path {
			t.Fatalf("partial copy entries = %v (%v), want only %q", entries, readErr, cleanupErr.Path)
		}
	}

	t.Run("copy_failure", func(t *testing.T) {
		tmp := t.TempDir()
		readErr := errors.New("source read failed")
		src := &lockingReader{t: t, dir: tmp, r: io.MultiReader(bytes.NewReader([]byte("partial")), failingReader{readErr})}
		_, err := StageFromReader(src, tmp, "partial.pdf")
		if !errors.Is(err, readErr) || !strings.Contains(err.Error(), readErr.Error()) {
			t.Fatalf("error = %v, want the copy failure %q kept", err, readErr)
		}
		assertPartialCopyKept(t, tmp, err)
	})

	t.Run("oversize", func(t *testing.T) {
		tmp := t.TempDir()
		src := &lockingReader{t: t, dir: tmp, r: io.LimitReader(zeroReader{}, MaxFileSize+1)}
		_, err := StageFromReader(src, tmp, "too-big.pdf")
		var over ErrOversize
		if !errors.As(err, &over) || !strings.Contains(err.Error(), string(model.ReasonOversize)) {
			t.Fatalf("error = %T (%v), want ErrOversize kept", err, err)
		}
		assertPartialCopyKept(t, tmp, err)
	})
}

func TestCleanupAllAttemptsEveryFile(t *testing.T) {
	lockedTmp := t.TempDir()
	openTmp := t.TempDir()
	stage := func(dir, name string) StagedFile {
		t.Helper()
		sf, err := StageFromReader(bytes.NewReader([]byte(name)), dir, name)
		if err != nil {
			t.Fatalf("stage %s: %v", name, err)
		}
		return sf
	}
	first := stage(lockedTmp, "first.pdf")
	middle := stage(openTmp, "middle.pdf")
	last := stage(lockedTmp, "last.pdf")
	lockDir(t, lockedTmp)

	err := cleanupAll([]StagedFile{first, middle, last})
	if _, statErr := os.Stat(middle.TempPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("removable copy after a failed sibling: stat = %v, want not exist", statErr)
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("cleanupAll error = %T (%v), want errors.Join of every failure", err, err)
	}
	var failedPaths []string
	for _, e := range joined.Unwrap() {
		var cleanupErr ErrCleanupFailed
		if errors.As(e, &cleanupErr) {
			failedPaths = append(failedPaths, cleanupErr.Path)
		}
	}
	if want := []string{first.TempPath, last.TempPath}; !slices.Equal(failedPaths, want) {
		t.Fatalf("failed paths = %v, want %v", failedPaths, want)
	}
}

func TestClassifyStageFailureKeepsCleanupCause(t *testing.T) {
	cleanupFailure := ErrCleanupFailed{Path: filepath.Join(t.TempDir(), "intake-1"), Err: os.ErrPermission}
	cases := []struct {
		name       string
		err        error
		wantReason model.Reason
	}{
		{"oversize", errors.Join(ErrOversize{Detail: "file too big"}, cleanupFailure), model.ReasonOversize},
		{"copy_failure", errors.Join(fmt.Errorf("stage bytes for %q: %w", "a.pdf", io.ErrUnexpectedEOF), cleanupFailure), model.ReasonPathRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pf := classifyStageFailure("dir/a.pdf", tc.err)
			if pf.Path != "dir/a.pdf" || pf.Reason != tc.wantReason {
				t.Fatalf("PathFailure = %+v, want path dir/a.pdf reason %s", pf, tc.wantReason)
			}
			var cleanupErr ErrCleanupFailed
			if !errors.As(pf.Err, &cleanupErr) || cleanupErr.Path != cleanupFailure.Path {
				t.Fatalf("PathFailure.Err = %T (%v), want ErrCleanupFailed for %q", pf.Err, pf.Err, cleanupFailure.Path)
			}
		})
	}
}
