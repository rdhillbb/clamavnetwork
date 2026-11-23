package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gateway/internal/model"
)

const (
	aes256KeySize      = 32
	objectDirMode      = 0o700
	cleanFileMode      = 0o640
	quarantineFileMode = 0o600
	metaSuffix         = ".meta.json"
	encSuffix          = ".enc"
	tempFilePrefix     = ".tmp-"
	quarantinePrefix   = "quarantine/"
	quarantineSegment  = "quarantine"
)

// CleanMeta holds safe-delivery metadata persisted alongside a clean object.
type CleanMeta = model.CleanMeta

// CleanLister enumerates stored clean objects without exposing quarantine objects,
// sidecar metadata files, or symlinks.
type CleanLister interface {
	ListClean(ctx context.Context, prefix string) ([]model.CleanObjectInfo, error)
}

// ObjectStore isolates clean objects from encrypted quarantine objects.
type ObjectStore interface {
	PutClean(ctx context.Context, key string, data []byte, meta CleanMeta) (string, error)
	PutQuarantine(ctx context.Context, key string, data []byte) (string, error)
	DeleteClean(ctx context.Context, key string) error
	OpenClean(ctx context.Context, key string) (io.ReadCloser, CleanMeta, error)
}

// QuarantineOpener decrypts and returns quarantined object bytes from isolated
// encrypted quarantine storage for authorized background sandbox analysis.
type QuarantineOpener interface {
	OpenQuarantine(ctx context.Context, key string) ([]byte, error)
}

var _ QuarantineOpener = (*LocalObjectStore)(nil)

// LocalObjectStore stores clean objects with sidecar metadata in cleanDir and
// AES-256-GCM encrypted quarantine blobs in an isolated quarantineDir.
type LocalObjectStore struct {
	cleanDir      string
	quarantineDir string
	gcm           cipher.AEAD
}

// NewLocalObjectStore constructs a LocalObjectStore requiring a 32-byte AES-256
// quarantine key supplied by the caller (never hardcoded).
func NewLocalObjectStore(cleanDir, quarantineDir string, quarantineKey []byte) (*LocalObjectStore, error) {
	if len(quarantineKey) != aes256KeySize {
		return nil, fmt.Errorf("new local object store: quarantine key must be %d bytes, got %d", aes256KeySize, len(quarantineKey))
	}
	if strings.TrimSpace(cleanDir) == "" {
		return nil, errors.New("new local object store: cleanDir must not be empty")
	}
	if strings.TrimSpace(quarantineDir) == "" {
		return nil, errors.New("new local object store: quarantineDir must not be empty")
	}

	absClean, err := filepath.Abs(filepath.Clean(cleanDir))
	if err != nil {
		return nil, fmt.Errorf("new local object store: resolve cleanDir %q: %w", cleanDir, err)
	}
	absQuarantine, err := filepath.Abs(filepath.Clean(quarantineDir))
	if err != nil {
		return nil, fmt.Errorf("new local object store: resolve quarantineDir %q: %w", quarantineDir, err)
	}
	if absClean == absQuarantine || isSubpath(absClean, absQuarantine) || isSubpath(absQuarantine, absClean) {
		return nil, fmt.Errorf("new local object store: cleanDir (%q) and quarantineDir (%q) must be disjoint", absClean, absQuarantine)
	}

	if err := os.MkdirAll(absClean, objectDirMode); err != nil {
		return nil, fmt.Errorf("new local object store: create cleanDir %q: %w", absClean, err)
	}
	if err := os.MkdirAll(absQuarantine, objectDirMode); err != nil {
		return nil, fmt.Errorf("new local object store: create quarantineDir %q: %w", absQuarantine, err)
	}

	resolvedClean, err := filepath.EvalSymlinks(absClean)
	if err != nil {
		return nil, fmt.Errorf("new local object store: eval cleanDir symlinks %q: %w", absClean, err)
	}
	resolvedQuarantine, err := filepath.EvalSymlinks(absQuarantine)
	if err != nil {
		return nil, fmt.Errorf("new local object store: eval quarantineDir symlinks %q: %w", absQuarantine, err)
	}

	// Lexically disjoint paths can still alias through symlinks.
	if resolvedClean == resolvedQuarantine || isSubpath(resolvedClean, resolvedQuarantine) || isSubpath(resolvedQuarantine, resolvedClean) {
		return nil, errors.New("new local object store: resolved clean and quarantine directories must be disjoint")
	}

	keyCopy := make([]byte, aes256KeySize)
	copy(keyCopy, quarantineKey)
	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		return nil, fmt.Errorf("new local object store: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new local object store: init gcm: %w", err)
	}

	return &LocalObjectStore{
		cleanDir:      resolvedClean,
		quarantineDir: resolvedQuarantine,
		gcm:           gcm,
	}, nil
}

// PutClean stores clean object bytes and its CleanMeta sidecar in cleanDir.
func (s *LocalObjectStore) PutClean(ctx context.Context, key string, data []byte, meta CleanMeta) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("put clean %q: %w", key, err)
	}
	relKey, targetPath, err := s.resolveCleanTarget(key)
	if err != nil {
		return "", fmt.Errorf("put clean %q: %w", key, err)
	}

	root, err := os.OpenRoot(s.cleanDir)
	if err != nil {
		return "", fmt.Errorf("put clean %q: open store root: %w", key, err)
	}
	defer root.Close()

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("put clean %q: marshal metadata: %w", key, err)
	}

	if err := root.MkdirAll(filepath.Dir(filepath.FromSlash(relKey)), objectDirMode); err != nil {
		return "", fmt.Errorf("put clean %q: create parent dir: %w", key, err)
	}
	if err := ensureAncestorDirsAreReal(s.cleanDir, filepath.Dir(targetPath)); err != nil {
		return "", fmt.Errorf("put clean %q: %w", key, err)
	}

	if err := writeFileAtomic(root, filepath.FromSlash(relKey), data, cleanFileMode); err != nil {
		return "", fmt.Errorf("put clean %q: write object: %w", key, err)
	}
	if err := writeFileAtomic(root, filepath.FromSlash(relKey)+metaSuffix, metaBytes, cleanFileMode); err != nil {
		cleanupErr := root.Remove(filepath.FromSlash(relKey))
		return "", fmt.Errorf("put clean %q: write metadata and rollback object: %w", key, errors.Join(err, cleanupErr))
	}
	return relKey, nil
}

// PutQuarantine encrypts data with AES-256-GCM (fresh random nonce per object)
// and writes nonce || ciphertext into quarantineDir with mode 0600.
func (s *LocalObjectStore) PutQuarantine(ctx context.Context, key string, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("put quarantine %q: %w", key, err)
	}
	relKey, targetPath, err := s.resolveQuarantineTarget(key)
	if err != nil {
		return "", fmt.Errorf("put quarantine %q: %w", key, err)
	}

	root, err := os.OpenRoot(s.quarantineDir)
	if err != nil {
		return "", fmt.Errorf("put quarantine %q: open store root: %w", key, err)
	}
	defer root.Close()

	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("put quarantine %q: generate nonce: %w", key, err)
	}
	sealed := s.gcm.Seal(nonce, nonce, data, nil)

	if err := root.MkdirAll(filepath.Dir(filepath.FromSlash(relKey)), objectDirMode); err != nil {
		return "", fmt.Errorf("put quarantine %q: create parent dir: %w", key, err)
	}
	if err := ensureAncestorDirsAreReal(s.quarantineDir, filepath.Dir(targetPath)); err != nil {
		return "", fmt.Errorf("put quarantine %q: %w", key, err)
	}

	if err := writeFileAtomic(root, filepath.FromSlash(relKey), sealed, quarantineFileMode); err != nil {
		return "", fmt.Errorf("put quarantine %q: write encrypted object: %w", key, err)
	}
	return quarantinePrefix + relKey, nil
}

// DeleteClean removes a clean object and its metadata sidecar for fail-closed rollback.
func (s *LocalObjectStore) DeleteClean(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete clean %q: %w", key, err)
	}
	relKey, _, err := s.resolveCleanTarget(key)
	if err != nil {
		return fmt.Errorf("delete clean %q: %w", key, err)
	}

	root, err := os.OpenRoot(s.cleanDir)
	if err != nil {
		return fmt.Errorf("delete clean %q: open store root: %w", key, err)
	}
	defer root.Close()

	if err := root.Remove(filepath.FromSlash(relKey)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete clean %q: remove object: %w", key, err)
	}
	if err := root.Remove(filepath.FromSlash(relKey) + metaSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete clean %q: remove metadata: %w", key, err)
	}
	return nil
}

// OpenClean opens a clean object and its CleanMeta strictly from cleanDir,
// rejecting path traversal, symlinks escaping cleanDir, and quarantine keys.
func (s *LocalObjectStore) OpenClean(ctx context.Context, key string) (io.ReadCloser, CleanMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: %w", key, err)
	}
	relKey, targetPath, err := s.resolveCleanTarget(key)
	if err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: %w", key, err)
	}

	root, err := os.OpenRoot(s.cleanDir)
	if err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: open store root: %w", key, err)
	}
	defer root.Close()

	if err := ensureRealRegularFile(s.cleanDir, targetPath); err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: %w", key, err)
	}

	metaPath := targetPath + metaSuffix
	if err := ensureRealRegularFile(s.cleanDir, metaPath); err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q metadata: %w", key, err)
	}
	metaBytes, err := root.ReadFile(filepath.FromSlash(relKey) + metaSuffix)
	if err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: read metadata: %w", key, err)
	}
	var meta CleanMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: decode metadata: %w", key, err)
	}

	f, err := root.Open(filepath.FromSlash(relKey))
	if err != nil {
		return nil, CleanMeta{}, fmt.Errorf("open clean %q: open object: %w", key, err)
	}
	return f, meta, nil
}

// ListClean enumerates clean objects matching prefix in deterministic key order,
// excluding .meta.json sidecars, temporary files, symlinks, and non-regular entries.
func (s *LocalObjectStore) ListClean(ctx context.Context, prefix string) ([]model.CleanObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list clean %q: %w", prefix, err)
	}
	cleanPrefix, err := parseSafeCleanPrefix(prefix)
	if err != nil {
		return nil, fmt.Errorf("list clean %q: %w", prefix, err)
	}

	root, err := os.OpenRoot(s.cleanDir)
	if err != nil {
		return nil, fmt.Errorf("list clean %q: open store root: %w", prefix, err)
	}
	defer root.Close()

	items := make([]model.CleanObjectInfo, 0)
	walkErr := filepath.WalkDir(s.cleanDir, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			return err
		}
		if path == s.cleanDir {
			return nil
		}
		// Never follow symlinks or enumerate non-regular special files.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return ensureAncestorDirsAreReal(s.cleanDir, path)
		}
		if !d.Type().IsRegular() {
			return nil
		}

		name := d.Name()
		if strings.HasSuffix(name, metaSuffix) || strings.HasSuffix(name, encSuffix) || strings.HasPrefix(name, tempFilePrefix) {
			return nil
		}

		rel, err := filepath.Rel(s.cleanDir, path)
		if err != nil {
			return fmt.Errorf("resolve relative key: %w", err)
		}
		relKey := filepath.ToSlash(rel)
		if cleanPrefix != "" && !strings.HasPrefix(relKey, cleanPrefix) {
			return nil
		}

		if err := ensureRealRegularFile(s.cleanDir, path); err != nil {
			return fmt.Errorf("verify regular clean object %q: %w", relKey, err)
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat clean object %q: %w", relKey, err)
		}

		meta, err := readCleanMetaIfPresent(root, s.cleanDir, relKey, path)
		if err != nil {
			return fmt.Errorf("read metadata for %q: %w", relKey, err)
		}
		items = append(items, model.CleanObjectInfo{
			Key:       relKey,
			SizeBytes: info.Size(),
			Meta:      meta,
		})
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("list clean %q: %w", prefix, walkErr)
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].Key < items[j].Key
	})
	return items, nil
}

func readCleanMetaIfPresent(root *os.Root, cleanDir, relKey, objPath string) (CleanMeta, error) {
	metaPath := objPath + metaSuffix
	if err := ensureRealRegularFile(cleanDir, metaPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CleanMeta{}, nil
		}
		return CleanMeta{}, err
	}
	metaBytes, err := root.ReadFile(filepath.FromSlash(relKey) + metaSuffix)
	if err != nil {
		return CleanMeta{}, err
	}
	var meta CleanMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return CleanMeta{}, fmt.Errorf("decode metadata: %w", err)
	}
	return meta, nil
}

// OpenQuarantine decrypts and returns a quarantined object using this store's AES-256-GCM key.
func (s *LocalObjectStore) OpenQuarantine(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open quarantine %q: %w", key, err)
	}
	relKey, targetPath, err := s.resolveQuarantineTarget(key)
	if err != nil {
		return nil, fmt.Errorf("open quarantine %q: %w", key, err)
	}

	root, err := os.OpenRoot(s.quarantineDir)
	if err != nil {
		return nil, fmt.Errorf("open quarantine %q: open store root: %w", key, err)
	}
	defer root.Close()
	if err := ensureRealRegularFile(s.quarantineDir, targetPath); err != nil {
		return nil, fmt.Errorf("open quarantine %q: %w", key, err)
	}

	sealed, err := root.ReadFile(filepath.FromSlash(relKey))
	if err != nil {
		return nil, fmt.Errorf("open quarantine %q: read encrypted object: %w", key, err)
	}
	nonceSize := s.gcm.NonceSize()
	if len(sealed) < nonceSize {
		return nil, fmt.Errorf("open quarantine %q: ciphertext shorter than nonce", key)
	}
	plaintext, err := s.gcm.Open(nil, sealed[:nonceSize], sealed[nonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("open quarantine %q: decrypt: %w", key, err)
	}
	return plaintext, nil
}

func (s *LocalObjectStore) resolveCleanTarget(key string) (string, string, error) {
	segments, err := parseSafeKeySegments(key)
	if err != nil {
		return "", "", err
	}
	if strings.EqualFold(segments[0], quarantineSegment) {
		return "", "", errors.New("quarantine keys are forbidden in clean storage")
	}
	last := segments[len(segments)-1]
	if strings.HasSuffix(last, metaSuffix) || strings.HasSuffix(last, encSuffix) {
		return "", "", errors.New("reserved object suffix in clean key")
	}
	relKey := strings.Join(segments, "/")
	targetPath := filepath.Join(append([]string{s.cleanDir}, segments...)...)
	if !isSubpath(s.cleanDir, targetPath) {
		return "", "", errors.New("key escapes clean directory")
	}
	return relKey, targetPath, nil
}

func (s *LocalObjectStore) resolveQuarantineTarget(key string) (string, string, error) {
	trimmed := strings.TrimPrefix(key, quarantinePrefix)
	segments, err := parseSafeKeySegments(trimmed)
	if err != nil {
		return "", "", err
	}
	if strings.EqualFold(segments[0], quarantineSegment) {
		segments = segments[1:]
		if len(segments) == 0 {
			return "", "", errors.New("quarantine key must include object name")
		}
	}
	last := segments[len(segments)-1]
	if !strings.HasSuffix(last, encSuffix) {
		segments[len(segments)-1] = last + encSuffix
	}
	relKey := strings.Join(segments, "/")
	targetPath := filepath.Join(append([]string{s.quarantineDir}, segments...)...)
	if !isSubpath(s.quarantineDir, targetPath) {
		return "", "", errors.New("key escapes quarantine directory")
	}
	return relKey, targetPath, nil
}

func parseSafeCleanPrefix(rawPrefix string) (string, error) {
	if rawPrefix == "" {
		return "", nil
	}
	hasTrailingSlash := strings.HasSuffix(rawPrefix, "/")
	trimmed := strings.TrimSuffix(rawPrefix, "/")
	segments, err := parseSafeKeySegments(trimmed)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(segments[0], quarantineSegment) {
		return "", errors.New("quarantine keys are forbidden in clean storage")
	}
	last := segments[len(segments)-1]
	if strings.HasSuffix(last, metaSuffix) || strings.HasSuffix(last, encSuffix) {
		return "", errors.New("reserved object suffix in clean prefix")
	}
	cleanPrefix := strings.Join(segments, "/")
	if hasTrailingSlash {
		cleanPrefix += "/"
	}
	return cleanPrefix, nil
}

func parseSafeKeySegments(rawKey string) ([]string, error) {
	if rawKey == "" {
		return nil, errors.New("object key must not be empty")
	}
	if strings.ContainsRune(rawKey, '\x00') || strings.ContainsRune(rawKey, '\\') {
		return nil, errors.New("object key contains invalid path characters")
	}
	if strings.HasPrefix(rawKey, "/") {
		return nil, errors.New("object key must be relative")
	}
	parts := strings.Split(rawKey, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("object key %q contains invalid path segment %q", rawKey, part)
		}
	}
	return parts, nil
}

func isSubpath(baseDir, candidate string) bool {
	rel, err := filepath.Rel(baseDir, candidate)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func ensureAncestorDirsAreReal(rootDir, dirPath string) error {
	rel, err := filepath.Rel(rootDir, dirPath)
	if err != nil {
		return fmt.Errorf("relative path check failed: %w", err)
	}
	if rel == "." {
		return nil
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("directory escapes store root")
	}
	cur := rootDir
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("stat directory %q: %w", seg, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("non-directory or symlink segment %q in store path", seg)
		}
	}
	return nil
}

func ensureRealRegularFile(rootDir, targetPath string) error {
	if err := ensureAncestorDirsAreReal(rootDir, filepath.Dir(targetPath)); err != nil {
		return err
	}
	info, err := os.Lstat(targetPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlinks are forbidden inside object store")
	}
	if !info.Mode().IsRegular() {
		return errors.New("object is not a regular file")
	}
	return nil
}

func writeFileAtomic(root *os.Root, targetPath string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmpName := filepath.Join(dir, tempFilePrefix+rand.Text())
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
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
	if err := root.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
