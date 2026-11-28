// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// AdvanceRecoveryRestartCounter durably increments the one-octet GTPv2-C
// restart counter. A stable lock file fences concurrent MME owners while the
// state file is atomically replaced and its parent directory is fsynced.
func AdvanceRecoveryRestartCounter(path string, bootstrap uint8) (uint8, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." {
		return 0, errors.New("s11: recovery counter requires a clean absolute file path")
	}
	directory := filepath.Dir(path)
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, fmt.Errorf("s11: open recovery counter lock: %w", err)
	}
	defer lock.Close()
	if err := validateCounterFile(lock, true); err != nil {
		return 0, fmt.Errorf("s11: recovery counter lock: %w", err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return 0, fmt.Errorf("s11: lock recovery counter: %w", err)
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN) //nolint:errcheck

	current := bootstrap
	state, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err == nil {
		if err := validateCounterFile(state, false); err != nil {
			_ = state.Close()
			return 0, fmt.Errorf("s11: recovery counter state: %w", err)
		}
		contents, readErr := io.ReadAll(state)
		closeErr := state.Close()
		if readErr != nil || closeErr != nil {
			return 0, fmt.Errorf("s11: read recovery counter: %w", errors.Join(readErr, closeErr))
		}
		parsed, parseErr := strconv.ParseUint(strings.TrimSpace(string(contents)), 10, 8)
		if parseErr != nil {
			return 0, fmt.Errorf("s11: parse recovery counter: %w", parseErr)
		}
		current = uint8(parsed)
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("s11: open recovery counter state: %w", err)
	}

	next := current + 1
	temporary, err := os.CreateTemp(directory, ".s11-recovery-counter.*")
	if err != nil {
		return 0, fmt.Errorf("s11: create recovery counter replacement: %w", err)
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		_ = temporary.Close()
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return 0, fmt.Errorf("s11: secure recovery counter replacement: %w", err)
	}
	if _, err := fmt.Fprintf(temporary, "%d\n", next); err != nil {
		return 0, fmt.Errorf("s11: write recovery counter replacement: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return 0, fmt.Errorf("s11: sync recovery counter replacement: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return 0, fmt.Errorf("s11: close recovery counter replacement: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return 0, fmt.Errorf("s11: install recovery counter replacement: %w", err)
	}
	removeTemporary = false
	parent, err := os.Open(directory)
	if err != nil {
		return 0, fmt.Errorf("s11: open recovery counter directory: %w", err)
	}
	syncErr := parent.Sync()
	closeErr := parent.Close()
	if syncErr != nil || closeErr != nil {
		return 0, fmt.Errorf("s11: sync recovery counter directory: %w", errors.Join(syncErr, closeErr))
	}
	return next, nil
}

func validateCounterFile(file *os.File, writable bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("must be a regular owner-only file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return errors.New("must have exactly one hard link")
	}
	if writable && info.Mode().Perm()&0o200 == 0 {
		return errors.New("must be owner-writable")
	}
	return nil
}
