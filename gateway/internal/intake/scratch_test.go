package intake

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	scratchFilePerm   = 0o600
	readOnlyDirPerm   = 0o500
	siblingFileName   = "sibling.txt"
	siblingFileBody   = "sibling must survive"
	outsideTargetBody = "outside target must survive"
)

func writeScratchTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), tempDirPerm); err != nil {
		t.Fatalf("create parent of %q: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(body), scratchFilePerm); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
}

func assertFileBody(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("%q content = %q, want %q", path, got, want)
	}
}

func assertDirEntries(t *testing.T, dir string, want int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %q: %v", dir, err)
	}
	if len(entries) != want {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("%q has %d entries %v, want %d", dir, len(entries), names, want)
	}
}

func TestAcquireServiceScratchRecoversAbandoned(t *testing.T) {
	tempDir := t.TempDir()
	scratchDir := filepath.Join(tempDir, ServiceScratchDirName)
	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "target.txt")

	writeScratchTestFile(t, filepath.Join(scratchDir, "abandoned.bin"), "abandoned copy")
	writeScratchTestFile(t, filepath.Join(scratchDir, "nested", "deeper", "spill.bin"), "nested copy")
	writeScratchTestFile(t, filepath.Join(tempDir, siblingFileName), siblingFileBody)
	writeScratchTestFile(t, outsideTarget, outsideTargetBody)
	if err := os.Symlink(outsideTarget, filepath.Join(scratchDir, "file-link")); err != nil {
		t.Fatalf("create file symlink: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(scratchDir, "dir-link")); err != nil {
		t.Fatalf("create dir symlink: %v", err)
	}
	assertDirEntries(t, scratchDir, 4)

	s, err := AcquireServiceScratch(tempDir)
	if err != nil {
		t.Fatalf("AcquireServiceScratch: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	if s.Dir() != scratchDir {
		t.Fatalf("Dir() = %q, want %q", s.Dir(), scratchDir)
	}
	assertDirEntries(t, scratchDir, 0)
	assertFileBody(t, filepath.Join(tempDir, siblingFileName), siblingFileBody)
	assertFileBody(t, outsideTarget, outsideTargetBody)
	assertDirEntries(t, outsideDir, 1)
}

func TestAcquireServiceScratchBusy(t *testing.T) {
	tempDir := t.TempDir()
	first, err := AcquireServiceScratch(tempDir)
	if err != nil {
		t.Fatalf("first AcquireServiceScratch: %v", err)
	}
	inflight := filepath.Join(first.Dir(), "inflight.bin")
	writeScratchTestFile(t, inflight, "in-flight copy")

	second, err := AcquireServiceScratch(tempDir)
	if !errors.Is(err, ErrScratchBusy) {
		t.Fatalf("second AcquireServiceScratch error = %v, want ErrScratchBusy", err)
	}
	if second != nil {
		t.Fatalf("second AcquireServiceScratch returned a scratch %+v with ErrScratchBusy", second)
	}
	if !strings.Contains(err.Error(), first.Dir()) {
		t.Fatalf("busy error %q does not name the folder %q", err, first.Dir())
	}
	assertFileBody(t, inflight, "in-flight copy")

	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	third, err := AcquireServiceScratch(tempDir)
	if err != nil {
		t.Fatalf("AcquireServiceScratch after the owner closed: %v", err)
	}
	nextInflight := filepath.Join(third.Dir(), "next-inflight.bin")
	writeScratchTestFile(t, nextInflight, "next in-flight copy")
	if err := first.Close(); err != nil {
		t.Errorf("repeated first Close: %v", err)
	}
	assertFileBody(t, nextInflight, "next in-flight copy")
	if err := third.Close(); err != nil {
		t.Fatalf("third Close: %v", err)
	}
}

func TestAcquireServiceScratchOpenFailureHasRecoveryStage(t *testing.T) {
	tempDir := t.TempDir()
	scratchPath := filepath.Join(tempDir, ServiceScratchDirName)
	writeScratchTestFile(t, scratchPath, "existing file")

	s, err := AcquireServiceScratch(tempDir)
	if err == nil || s != nil {
		t.Fatalf("AcquireServiceScratch with a file at the scratch path = %v, %v, want an error only", s, err)
	}
	if !strings.Contains(err.Error(), "scratch_recovery") || !strings.Contains(err.Error(), scratchPath) {
		t.Fatalf("error %q must include the recovery stage and %q", err, scratchPath)
	}
	assertFileBody(t, scratchPath, "existing file")
}

func TestAcquireServiceScratchRecoveryFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the read-only folder permission that forces the removal failure")
	}
	tempDir := t.TempDir()
	scratchDir := filepath.Join(tempDir, ServiceScratchDirName)
	stuck := filepath.Join(scratchDir, "stuck.bin")
	writeScratchTestFile(t, stuck, "stuck copy")
	if err := os.Chmod(scratchDir, readOnlyDirPerm); err != nil {
		t.Fatalf("make scratch read-only: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(scratchDir, tempDirPerm); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("restore scratch permissions: %v", err)
		}
	})

	s, err := AcquireServiceScratch(tempDir)
	if err == nil {
		t.Fatalf("AcquireServiceScratch on a read-only scratch succeeded, want a scratch_recovery error")
	}
	if s != nil {
		t.Fatalf("AcquireServiceScratch returned a scratch %+v with error %v", s, err)
	}
	if !strings.Contains(err.Error(), "scratch_recovery") {
		t.Fatalf("error %q does not contain scratch_recovery", err)
	}
	if !strings.Contains(err.Error(), stuck) {
		t.Fatalf("error %q does not name the failing path %q", err, stuck)
	}
	if errors.Is(err, ErrScratchBusy) {
		t.Fatalf("recovery failure %q matched ErrScratchBusy", err)
	}
	assertFileBody(t, stuck, "stuck copy")

	if err := os.Chmod(scratchDir, tempDirPerm); err != nil {
		t.Fatalf("restore scratch permissions: %v", err)
	}
	retry, err := AcquireServiceScratch(tempDir)
	if err != nil {
		t.Fatalf("AcquireServiceScratch after fixing permissions: %v", err)
	}
	assertDirEntries(t, scratchDir, 0)
	if err := retry.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
}

func TestServiceScratchCloseRemovesFolder(t *testing.T) {
	tempDir := t.TempDir()
	scratchDir := filepath.Join(tempDir, ServiceScratchDirName)
	writeScratchTestFile(t, filepath.Join(tempDir, siblingFileName), siblingFileBody)

	s, err := AcquireServiceScratch(tempDir)
	if err != nil {
		t.Fatalf("AcquireServiceScratch: %v", err)
	}
	info, err := os.Lstat(scratchDir)
	if err != nil {
		t.Fatalf("stat scratch folder: %v", err)
	}
	if !info.IsDir() || info.Mode().Perm() != tempDirPerm {
		t.Fatalf("scratch folder mode = %v, want directory with %o", info.Mode(), tempDirPerm)
	}
	writeScratchTestFile(t, filepath.Join(s.Dir(), "leftover.bin"), "leftover copy")
	writeScratchTestFile(t, filepath.Join(s.Dir(), "nested", "spill.bin"), "nested leftover")

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Lstat(scratchDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat scratch folder after Close error = %v, want not exist", err)
	}
	assertDirEntries(t, tempDir, 1)
	assertFileBody(t, filepath.Join(tempDir, siblingFileName), siblingFileBody)
	if err := s.lock.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("lock descriptor close after Close error = %v, want os.ErrClosed (lock still held)", err)
	}
}

func TestAcquireServiceScratchRejectsSymlinkedFolder(t *testing.T) {
	tempDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "target.txt")
	writeScratchTestFile(t, outsideTarget, outsideTargetBody)
	if err := os.Symlink(outsideDir, filepath.Join(tempDir, ServiceScratchDirName)); err != nil {
		t.Fatalf("create scratch symlink: %v", err)
	}

	s, err := AcquireServiceScratch(tempDir)
	if err == nil {
		t.Fatalf("AcquireServiceScratch through a symlinked scratch folder succeeded (close: %v)", s.Close())
	}
	assertFileBody(t, outsideTarget, outsideTargetBody)
	assertDirEntries(t, outsideDir, 1)
}
