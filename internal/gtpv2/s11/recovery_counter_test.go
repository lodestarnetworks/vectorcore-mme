// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAdvanceRecoveryRestartCounterIsDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s11-recovery-counter")
	first, err := AdvanceRecoveryRestartCounter(path, 9)
	if err != nil {
		t.Fatal(err)
	}
	second, err := AdvanceRecoveryRestartCounter(path, 9)
	if err != nil {
		t.Fatal(err)
	}
	if first != 10 || second != 11 {
		t.Fatalf("durable counters = %d, %d; want 10, 11", first, second)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "11\n" {
		t.Fatalf("counter state = %q, want 11", contents)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("counter mode = %o, want 600", info.Mode().Perm())
	}
}

func TestAdvanceRecoveryRestartCounterWrapsAtOneOctet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s11-recovery-counter")
	if err := os.WriteFile(path, []byte("255\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := AdvanceRecoveryRestartCounter(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Fatalf("wrapped counter = %d, want 0", got)
	}
}

func TestAdvanceRecoveryRestartCounterRejectsUnsafeState(t *testing.T) {
	directory := t.TempDir()
	t.Run("relative", func(t *testing.T) {
		if _, err := AdvanceRecoveryRestartCounter("counter", 1); err == nil {
			t.Fatal("relative counter path was accepted")
		}
	})
	t.Run("permissions", func(t *testing.T) {
		path := filepath.Join(directory, "insecure")
		if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// A restrictive process umask may remove the group/other bits passed
		// to WriteFile. Set the deliberately unsafe mode explicitly so this
		// negative test exercises the validator under secure release builds.
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := AdvanceRecoveryRestartCounter(path, 1); err == nil {
			t.Fatal("group-readable counter state was accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(directory, "target")
		path := filepath.Join(directory, "symlink")
		if err := os.WriteFile(target, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := AdvanceRecoveryRestartCounter(path, 1); err == nil {
			t.Fatal("symlink counter state was accepted")
		}
	})
}

func TestAdvanceRecoveryRestartCounterIsExclusivelyFenced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s11-recovery-counter")
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN) //nolint:errcheck
	if _, err := AdvanceRecoveryRestartCounter(path, 1); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("concurrent counter owner was not rejected: %v", err)
	}
}
