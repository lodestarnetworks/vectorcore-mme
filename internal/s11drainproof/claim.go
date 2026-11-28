// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11drainproof

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// ClaimedProof is a proof atomically removed from its public path.  Commit
// durably unlinks the private claimed name after the database reconciliation
// succeeds.  Close without Commit intentionally leaves the claimed inode in
// place, while still making the canonical proof one-shot.
type ClaimedProof struct {
	Proof Proof

	mu      sync.Mutex
	dirFD   int
	name    string
	closed  bool
	removed bool
}

// Claim atomically removes a proof from its canonical name, opens it without
// following symlinks through a directory hierarchy opened component-by-
// component with O_NOFOLLOW, and strictly decodes a bounded regular 0600 file
// owned by this process's effective uid.
func Claim(path string) (*ClaimedProof, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("drain proof path must be a clean absolute file path")
	}
	base := filepath.Base(path)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return nil, fmt.Errorf("drain proof path must name a file")
	}
	dirFD, err := openDirectoryNoSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open drain proof directory: %w", err)
	}
	closeDir := true
	defer func() {
		if closeDir {
			_ = unix.Close(dirFD)
		}
	}()

	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, fmt.Errorf("generate drain proof claim name: %w", err)
	}
	claimedName := ".s11-drain-proof.claimed-" + hex.EncodeToString(suffix[:])
	if err := unix.Renameat2(dirFD, base, dirFD, claimedName, unix.RENAME_NOREPLACE); err != nil {
		return nil, fmt.Errorf("atomically claim drain proof: %w", err)
	}
	if err := unix.Fsync(dirFD); err != nil {
		return nil, fmt.Errorf("sync claimed drain proof directory: %w", err)
	}

	fd, err := unix.Openat(dirFD, claimedName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open claimed drain proof: %w", err)
	}
	file := os.NewFile(uintptr(fd), claimedName)
	if file == nil {
		_ = unix.Close(fd)
		return nil, errors.New("wrap claimed drain proof descriptor")
	}
	defer file.Close()

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("stat claimed drain proof: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("claimed drain proof is not a regular file")
	}
	if stat.Mode&0o7777 != 0o600 {
		return nil, fmt.Errorf("claimed drain proof mode is %04o, require 0600", stat.Mode&0o7777)
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("claimed drain proof uid is %d, require effective uid %d", stat.Uid, os.Geteuid())
	}
	if stat.Nlink != 1 {
		return nil, fmt.Errorf("claimed drain proof link count is %d, require 1", stat.Nlink)
	}
	if stat.Size <= 0 || stat.Size > MaxSize {
		return nil, fmt.Errorf("claimed drain proof size is %d, require 1..%d", stat.Size, MaxSize)
	}

	decoder := json.NewDecoder(io.LimitReader(file, MaxSize+1))
	decoder.DisallowUnknownFields()
	var proof Proof
	if err := decoder.Decode(&proof); err != nil {
		return nil, fmt.Errorf("decode claimed drain proof: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values")
		}
		return nil, fmt.Errorf("decode claimed drain proof trailing data: %w", err)
	}

	closeDir = false
	return &ClaimedProof{Proof: proof, dirFD: dirFD, name: claimedName}, nil
}

// Commit durably removes an already-claimed proof.  It is idempotent.
func (c *ClaimedProof) Commit() error {
	if c == nil {
		return errors.New("nil claimed drain proof")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		if c.removed {
			return nil
		}
		return errors.New("claimed drain proof already closed without commit")
	}
	if err := unix.Unlinkat(c.dirFD, c.name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove claimed drain proof: %w", err)
	}
	if err := unix.Fsync(c.dirFD); err != nil {
		return fmt.Errorf("sync consumed drain proof directory: %w", err)
	}
	c.removed = true
	c.closed = true
	return unix.Close(c.dirFD)
}

// Close releases the pinned directory without making an uncommitted claim
// reusable.  A subsequent offline drain publishes a fresh canonical proof.
func (c *ClaimedProof) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return unix.Close(c.dirFD)
}

func openDirectoryNoSymlinks(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, fmt.Errorf("directory must be a clean absolute path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	trimmed := strings.TrimPrefix(path, string(filepath.Separator))
	if trimmed == "" {
		return fd, nil
	}
	for _, component := range strings.Split(trimmed, string(filepath.Separator)) {
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}
