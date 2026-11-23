// Package intake implements staging-root path confinement, bounded file staging
// with SHA-256 hashing, and strict content-based 6-type file classification.
package intake

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"gateway/internal/model"
)

const (
	// MaxFileSize caps each staged artifact at 100 MiB.
	MaxFileSize = 100 << 20
	// MaxBatchBytes caps total staged bytes per directory intake at 500 MiB.
	MaxBatchBytes = 500 << 20
	// MaxBatchFiles caps total staged files per directory intake at 100 files.
	MaxBatchFiles = 100

	tempFilePattern = "intake-*"
	tempDirPerm     = 0o700
	parentDirSeg    = ".."
	// stageFailedDetail labels a staging failure that is not a path rejection but left a copy behind.
	stageFailedDetail = "staging failed"
)

// StagedFile holds a bounded, SHA-256-hashed temporary copy of an intake artifact.
// Cleanup is idempotent: it returns nil when the copy is gone or was never there, and
// ErrCleanupFailed for any other removal error.
type StagedFile struct {
	OriginalPath   string
	RelPath        string
	TempPath       string
	SizeBytes      int64
	OriginalSHA256 string
	Cleanup        func() error
}

// ErrCleanupFailed indicates a ScanGate-owned staged copy could not be removed.
type ErrCleanupFailed struct {
	Path string
	Err  error
}

// Error names the staged copy that could not be removed and the removal cause.
func (e ErrCleanupFailed) Error() string {
	return fmt.Sprintf("remove staged temp file %q: %v", e.Path, e.Err)
}

// Unwrap returns the removal cause.
func (e ErrCleanupFailed) Unwrap() error {
	return e.Err
}

// ErrPathRejected indicates a path pointer violated staging-root confinement or
// targeted a non-regular file (symlink, FIFO, socket, or device).
type ErrPathRejected struct {
	Path   string
	Detail string
}

// Error returns the structured path_rejected error string.
func (e ErrPathRejected) Error() string {
	if e.Path == "" {
		return fmt.Sprintf("%s: %s", model.ReasonPathRejected, e.Detail)
	}
	return fmt.Sprintf("%s (%s): %s", model.ReasonPathRejected, e.Path, e.Detail)
}

// ErrOversize indicates an individual file or directory batch exceeded size or file-count limits.
type ErrOversize struct {
	Detail string
}

// Error returns the structured oversize error string.
func (e ErrOversize) Error() string {
	return fmt.Sprintf("%s: %s", model.ReasonOversize, e.Detail)
}

// PathFailure records a per-file staging failure during directory traversal so valid
// sibling files continue processing.
type PathFailure struct {
	Path   string
	Reason model.Reason
	Err    error
}

// StageFromPath resolves rawPath inside stagingRoot (file or directory), enforces canonical
// root confinement, rejects symlinks and non-regular files, and copies bounded regular files
// into tempDir with SHA-256 digests and Cleanup callbacks.
func StageFromPath(stagingRoot, rawPath string, tempDir string) ([]StagedFile, []PathFailure, error) {
	realRoot, absRoot, err := resolveStagingRoot(stagingRoot, rawPath)
	if err != nil {
		return nil, nil, err
	}

	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, nil, ErrPathRejected{Path: rawPath, Detail: fmt.Sprintf("open staging root: %v", err)}
	}
	defer root.Close()

	candidate, err := buildCandidatePath(absRoot, rawPath)
	if err != nil {
		return nil, nil, err
	}

	linfo, err := os.Lstat(candidate)
	if err != nil {
		return nil, nil, ErrPathRejected{Path: rawPath, Detail: fmt.Sprintf("stat path: %v", err)}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, ErrPathRejected{Path: rawPath, Detail: "symlinks are not permitted"}
	}

	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, nil, ErrPathRejected{Path: rawPath, Detail: fmt.Sprintf("resolve canonical path: %v", err)}
	}
	if !isWithinRoot(realRoot, realTarget) {
		return nil, nil, ErrPathRejected{Path: rawPath, Detail: "canonical path escapes staging root"}
	}

	if tempDir != "" {
		if err := os.MkdirAll(tempDir, tempDirPerm); err != nil {
			return nil, nil, fmt.Errorf("create staging temp dir %q: %w", tempDir, err)
		}
	}

	if !linfo.IsDir() {
		if !linfo.Mode().IsRegular() {
			return nil, nil, ErrPathRejected{
				Path:   rawPath,
				Detail: fmt.Sprintf("non-regular file mode %s", linfo.Mode().Type()),
			}
		}
		rel := relPathForDisplay(realRoot, realTarget, rawPath)
		sf, err := stageRegularFile(root, realTarget, rel, tempDir)
		if err != nil {
			return nil, nil, err
		}
		return []StagedFile{sf}, nil, nil
	}

	return stageDirectory(root, realRoot, realTarget, tempDir)
}

// StageFromReader copies up to MaxFileSize bytes from r into a temp file in tempDir,
// computing OriginalSHA256 and rejecting payloads exceeding MaxFileSize with ErrOversize.
func StageFromReader(r io.Reader, tempDir, name string) (StagedFile, error) {
	if r == nil {
		return StagedFile{}, fmt.Errorf("stage reader %q: nil reader", name)
	}
	if tempDir != "" {
		if err := os.MkdirAll(tempDir, tempDirPerm); err != nil {
			return StagedFile{}, fmt.Errorf("create staging temp dir %q: %w", tempDir, err)
		}
	}

	tmpFile, err := os.CreateTemp(tempDir, tempFilePattern)
	if err != nil {
		return StagedFile{}, fmt.Errorf("create temp file for %q: %w", name, err)
	}
	tempPath := tmpFile.Name()
	cleanupTemp := func() error {
		return removeStagedCopy(tempPath)
	}

	hasher := sha256.New()
	limited := io.LimitReader(r, MaxFileSize+1)
	n, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	closeErr := tmpFile.Close()

	if copyErr != nil {
		return StagedFile{}, joinCleanupFailure(fmt.Errorf("stage bytes for %q: %w", name, copyErr), cleanupTemp())
	}
	if closeErr != nil {
		return StagedFile{}, joinCleanupFailure(fmt.Errorf("close staged file for %q: %w", name, closeErr), cleanupTemp())
	}
	if n > MaxFileSize {
		return StagedFile{}, joinCleanupFailure(ErrOversize{
			Detail: fmt.Sprintf("input %q exceeds max file size of %d bytes", name, MaxFileSize),
		}, cleanupTemp())
	}

	rel := ""
	if name != "" {
		rel = filepath.Base(name)
	}

	return StagedFile{
		OriginalPath:   name,
		RelPath:        rel,
		TempPath:       tempPath,
		SizeBytes:      n,
		OriginalSHA256: hex.EncodeToString(hasher.Sum(nil)),
		Cleanup:        cleanupTemp,
	}, nil
}

func resolveStagingRoot(stagingRoot, rawPath string) (realRoot string, absRoot string, err error) {
	if strings.TrimSpace(stagingRoot) == "" {
		return "", "", ErrPathRejected{Path: rawPath, Detail: "staging root is empty"}
	}
	if strings.ContainsRune(stagingRoot, 0) {
		return "", "", ErrPathRejected{Path: rawPath, Detail: "staging root contains NUL byte"}
	}
	if strings.TrimSpace(rawPath) == "" {
		return "", "", ErrPathRejected{Path: rawPath, Detail: "input path is empty"}
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", "", ErrPathRejected{Path: rawPath, Detail: "input path contains NUL byte"}
	}

	absRoot, err = filepath.Abs(stagingRoot)
	if err != nil {
		return "", "", ErrPathRejected{Path: rawPath, Detail: fmt.Sprintf("abs staging root: %v", err)}
	}
	realRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", "", ErrPathRejected{Path: rawPath, Detail: fmt.Sprintf("resolve staging root: %v", err)}
	}
	rootInfo, err := os.Stat(realRoot)
	if err != nil || !rootInfo.IsDir() {
		return "", "", ErrPathRejected{Path: rawPath, Detail: "staging root is not an accessible directory"}
	}
	return realRoot, absRoot, nil
}

func buildCandidatePath(absRoot, rawPath string) (string, error) {
	if containsParentSegment(rawPath) {
		return "", ErrPathRejected{Path: rawPath, Detail: "parent traversal segment '..' is not permitted"}
	}

	var candidate string
	if filepath.IsAbs(rawPath) {
		candidate = filepath.Clean(rawPath)
	} else {
		candidate = filepath.Clean(filepath.Join(absRoot, rawPath))
	}

	if !isWithinRoot(absRoot, candidate) {
		return "", ErrPathRejected{Path: rawPath, Detail: "path escapes staging root"}
	}
	return candidate, nil
}

func containsParentSegment(p string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == parentDirSeg {
			return true
		}
	}
	return false
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != parentDirSeg && !strings.HasPrefix(rel, parentDirSeg+string(filepath.Separator))
}

func relPathForDisplay(realRoot, realTarget, fallback string) string {
	if rel, err := filepath.Rel(realRoot, realTarget); err == nil && rel != "." {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(fallback)
}

func stageDirectory(root *os.Root, realRoot, realDir, tempDir string) ([]StagedFile, []PathFailure, error) {
	var staged []StagedFile
	var failures []PathFailure
	var totalBytes int64
	start, err := filepath.Rel(realRoot, realDir)
	if err != nil {
		return nil, nil, ErrPathRejected{Path: realDir, Detail: err.Error()}
	}

	var walk func(string)
	walk = func(rel string) {
		reject := func(err error) { failures = append(failures, classifyStageFailure(filepath.ToSlash(rel), err)) }
		info, err := root.Lstat(rel)
		if err != nil {
			reject(ErrPathRejected{Path: rel, Detail: fmt.Sprintf("stat staged path: %v", err)})
			return
		}
		if info.IsDir() {
			// Anchor traversal to the root descriptor; pathname checks alone race parent renames.
			dir, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				reject(ErrPathRejected{Path: rel, Detail: fmt.Sprintf("open staged directory: %v", err)})
				return
			}
			entries, readErr := dir.ReadDir(-1)
			closeErr := dir.Close()
			if err := errors.Join(readErr, closeErr); err != nil {
				reject(ErrPathRejected{Path: rel, Detail: fmt.Sprintf("read staged directory: %v", err)})
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, entry := range entries {
				walk(filepath.Join(rel, entry.Name()))
			}
			return
		}
		if !info.Mode().IsRegular() {
			reject(ErrPathRejected{Path: rel, Detail: fmt.Sprintf("non-regular file mode %s", info.Mode().Type())})
			return
		}
		if len(staged) >= MaxBatchFiles {
			reject(ErrOversize{Detail: fmt.Sprintf("batch file limit (%d) exceeded at %s", MaxBatchFiles, rel)})
			return
		}
		if info.Size() > MaxFileSize {
			reject(ErrOversize{Detail: fmt.Sprintf("file %s (%d bytes) exceeds max file size (%d bytes)", rel, info.Size(), MaxFileSize)})
			return
		}
		if totalBytes+info.Size() > MaxBatchBytes {
			reject(ErrOversize{Detail: fmt.Sprintf("batch byte limit (%d) exceeded by %s", MaxBatchBytes, rel)})
			return
		}
		sf, err := stageRegularFile(root, filepath.Join(realRoot, rel), filepath.ToSlash(rel), tempDir)
		if err != nil {
			reject(err)
			return
		}
		if totalBytes+sf.SizeBytes > MaxBatchBytes {
			reject(joinCleanupFailure(ErrOversize{Detail: fmt.Sprintf("batch byte limit (%d) exceeded by %s", MaxBatchBytes, rel)}, sf.Cleanup()))
			return
		}
		totalBytes += sf.SizeBytes
		staged = append(staged, sf)
	}
	walk(start)
	return staged, failures, nil
}

func stageRegularFile(root *os.Root, realPath, relPath, tempDir string) (StagedFile, error) {
	linfo, err := root.Lstat(filepath.FromSlash(relPath))
	if err != nil {
		return StagedFile{}, ErrPathRejected{Path: relPath, Detail: fmt.Sprintf("lstat file: %v", err)}
	}
	if !linfo.Mode().IsRegular() {
		return StagedFile{}, ErrPathRejected{
			Path:   relPath,
			Detail: fmt.Sprintf("non-regular file mode %s", linfo.Mode().Type()),
		}
	}
	if linfo.Size() > MaxFileSize {
		return StagedFile{}, ErrOversize{
			Detail: fmt.Sprintf("file %s (%d bytes) exceeds max file size (%d bytes)", relPath, linfo.Size(), MaxFileSize),
		}
	}

	// O_NONBLOCK prevents open(2) from blocking if a regular file is raced with a FIFO,
	// while O_NOFOLLOW rejects symlinks at open time.
	f, err := root.OpenFile(filepath.FromSlash(relPath), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return StagedFile{}, ErrPathRejected{Path: relPath, Detail: fmt.Sprintf("open regular file: %v", err)}
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return StagedFile{}, ErrPathRejected{Path: relPath, Detail: fmt.Sprintf("stat opened file: %v", err)}
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return StagedFile{}, ErrPathRejected{Path: relPath, Detail: "file changed or is not regular during open"}
	}

	sf, err := StageFromReader(f, tempDir, relPath)
	if err != nil {
		return StagedFile{}, err
	}
	sf.OriginalPath = realPath
	sf.RelPath = relPath
	return sf, nil
}

func classifyStageFailure(relPath string, err error) PathFailure {
	var oversizeErr ErrOversize
	if errors.As(err, &oversizeErr) {
		return PathFailure{Path: relPath, Reason: model.ReasonOversize, Err: err}
	}
	var rejectedErr ErrPathRejected
	if errors.As(err, &rejectedErr) {
		return PathFailure{Path: relPath, Reason: model.ReasonPathRejected, Err: err}
	}
	var cleanupErr ErrCleanupFailed
	if errors.As(err, &cleanupErr) {
		// Wrapping (not flattening) keeps the leftover copy recognizable to the verdict mapping.
		return PathFailure{
			Path:   relPath,
			Reason: model.ReasonPathRejected,
			Err:    fmt.Errorf("%w: %w", ErrPathRejected{Path: relPath, Detail: stageFailedDetail}, err),
		}
	}
	return PathFailure{
		Path:   relPath,
		Reason: model.ReasonPathRejected,
		Err:    ErrPathRejected{Path: relPath, Detail: err.Error()},
	}
}

// cleanupAll attempts every staged copy and joins every removal failure.
func cleanupAll(staged []StagedFile) error {
	var errs []error
	for _, sf := range staged {
		if sf.Cleanup != nil {
			errs = append(errs, sf.Cleanup())
		}
	}
	return errors.Join(errs...)
}

// removeStagedCopy removes one ScanGate-owned copy; an already absent copy counts as removed.
func removeStagedCopy(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrCleanupFailed{Path: path, Err: err}
	}
	return nil
}

// joinCleanupFailure returns err unchanged when cleanup succeeded, so its type stays as before.
func joinCleanupFailure(err, cleanupErr error) error {
	if cleanupErr == nil {
		return err
	}
	return errors.Join(err, cleanupErr)
}
