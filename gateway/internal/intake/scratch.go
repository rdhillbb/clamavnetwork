package intake

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	// ServiceScratchDirName is the service-owned scratch subfolder of the serve temp folder.
	// A subfolder, not the temp folder itself, because the temp folder may be shared.
	ServiceScratchDirName = "serve-scratch"

	// scratchRecoveryStage names the cleanup stage in recovery errors for operator diagnostics.
	scratchRecoveryStage = "scratch_recovery"
)

// ErrScratchBusy reports that another live owner holds the service scratch lock.
var ErrScratchBusy = errors.New("service scratch folder is busy (held by another owner)")

// ServiceScratch is an exclusively locked service scratch folder. The lock is a flock on
// the folder itself: the kernel frees it when the owner dies, so whatever a later acquirer
// finds inside was abandoned (ownership, not file names or age).
type ServiceScratch struct {
	dir       string
	parent    *os.Root
	root      *os.Root
	lock      *os.File
	closeOnce sync.Once
	closeErr  error
}

// AcquireServiceScratch creates <tempDir>/serve-scratch, takes its exclusive non-blocking
// lock and removes every abandoned entry inside it. A live owner yields ErrScratchBusy and
// nothing is removed. A removal failure releases the lock and returns a scratch_recovery
// error naming the failing path.
func AcquireServiceScratch(tempDir string) (_ *ServiceScratch, err error) {
	s := &ServiceScratch{dir: filepath.Join(tempDir, ServiceScratchDirName)}
	defer func() {
		if err != nil {
			if !errors.Is(err, ErrScratchBusy) {
				err = fmt.Errorf("%s: %w", scratchRecoveryStage, err)
			}
			err = errors.Join(err, s.release())
		}
	}()

	parentDir := filepath.Dir(s.dir)
	if err := os.MkdirAll(parentDir, tempDirPerm); err != nil {
		return nil, fmt.Errorf("create scratch parent %q: %w", parentDir, err)
	}
	s.parent, err = os.OpenRoot(parentDir)
	if err != nil {
		return nil, fmt.Errorf("open scratch parent %q: %w", parentDir, err)
	}
	if err := s.parent.Mkdir(ServiceScratchDirName, tempDirPerm); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create service scratch %q: %w", s.dir, err)
	}
	s.root, err = s.parent.OpenRoot(ServiceScratchDirName)
	if err != nil {
		return nil, fmt.Errorf("open service scratch %q: %w", s.dir, err)
	}
	// Open the lock from the same directory handle used for all recursive deletion.
	s.lock, err = s.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open service scratch lock %q: %w", s.dir, err)
	}

	if err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = ErrScratchBusy
		}
		return nil, fmt.Errorf("lock service scratch %q: %w", s.dir, err)
	}
	if err := s.verifyLockedPath(); err != nil {
		return nil, err
	}
	if err := s.removeContents(); err != nil {
		return nil, err
	}
	return s, nil
}

// Dir returns the locked scratch folder path.
func (s *ServiceScratch) Dir() string {
	return s.dir
}

// Close removes any leftovers and the folder, then releases the lock.
// Repeated calls return the first result because a later owner may have reused the path.
func (s *ServiceScratch) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = errors.Join(s.removeFolder(), s.release())
	})
	return s.closeErr
}

func (s *ServiceScratch) removeFolder() error {
	if err := s.verifyLockedPath(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := s.removeContents(); err != nil {
		return err
	}
	if err := s.verifyLockedPath(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	// Use a nonrecursive unlink for the folder name so only the locked directory's
	// contents are ever traversed.
	if err := s.parent.Remove(ServiceScratchDirName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove service scratch %q: %w", s.dir, err)
	}
	return nil
}

// A lock on an unlinked directory does not protect its replacement. Lstat also
// rejects a scratch name that is itself a symlink, even within the temp folder.
func (s *ServiceScratch) verifyLockedPath() error {
	lockedInfo, err := s.lock.Stat()
	if err != nil {
		return fmt.Errorf("stat locked service scratch %q: %w", s.dir, err)
	}
	pathInfo, err := s.parent.Lstat(ServiceScratchDirName)
	if err != nil {
		return fmt.Errorf("stat service scratch %q: %w", s.dir, err)
	}
	if !os.SameFile(lockedInfo, pathInfo) {
		return fmt.Errorf("verify service scratch %q: path differs from locked folder: %w", s.dir, ErrScratchBusy)
	}
	return nil
}

func (s *ServiceScratch) removeContents() error {
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return fmt.Errorf("list service scratch %q: %w", s.dir, err)
	}
	var errs []error
	for _, entry := range entries {
		if err := s.root.RemoveAll(entry.Name()); err != nil {
			errs = append(errs, fmt.Errorf("remove scratch entry %q: %w", filepath.Join(s.dir, entry.Name()), err))
		}
	}
	return errors.Join(errs...)
}

func (s *ServiceScratch) release() error {
	var errs []error
	if s.lock != nil {
		if err := s.lock.Close(); err != nil {
			errs = append(errs, fmt.Errorf("release service scratch lock %q: %w", s.dir, err))
		}
	}
	if s.root != nil {
		if err := s.root.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close service scratch %q: %w", s.dir, err))
		}
	}
	if s.parent != nil {
		if err := s.parent.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close scratch parent %q: %w", s.parent.Name(), err))
		}
	}
	return errors.Join(errs...)
}
