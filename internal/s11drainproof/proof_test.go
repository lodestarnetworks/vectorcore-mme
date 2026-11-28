// Modified for the Lodestar Networks distribution of VectorCore MME.

package s11drainproof

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAtomicAndInvalidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proof.json")
	proof := Proof{Schema: Schema, ProtocolVersion: ProtocolVersion, ToolVersion: ToolVersion, Nonce: strings.Repeat("a", 64)}
	if err := WriteAtomic(path, proof); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("proof mode = %v, want regular 0600", info.Mode())
	}
	if err := Invalidate(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("proof remains after invalidation: %v", err)
	}
}

func TestClaimIsOneShotAndStrict(t *testing.T) {
	t.Run("commit", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "proof.json")
		proof := Proof{Schema: Schema, ProtocolVersion: ProtocolVersion, ToolVersion: ToolVersion, Nonce: strings.Repeat("a", 64)}
		if err := WriteAtomic(path, proof); err != nil {
			t.Fatal(err)
		}
		claimed, err := Claim(path)
		if err != nil {
			t.Fatal(err)
		}
		if claimed.Proof.Nonce != proof.Nonce {
			t.Fatalf("claimed nonce = %q", claimed.Proof.Nonce)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("canonical proof remained after claim: %v", err)
		}
		if err := claimed.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := Claim(path); err == nil {
			t.Fatal("consumed proof was reusable")
		}
	})

	t.Run("unknown-field", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "proof.json")
		raw, err := json.Marshal(map[string]any{
			"schema": Schema, "protocol_version": ProtocolVersion,
			"tool_version": ToolVersion, "nonce": strings.Repeat("b", 64),
			"unexpected": true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Claim(path); err == nil {
			t.Fatal("proof with unknown JSON field was accepted")
		}
	})

	t.Run("mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "proof.json")
		if err := os.WriteFile(path, []byte(`{"schema":"x"}`), 0o640); err != nil {
			t.Fatal(err)
		}
		// Do not let a restrictive test-runner umask silently turn the
		// intentionally insecure fixture into an acceptable 0600 file.
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := Claim(path); err == nil {
			t.Fatal("non-0600 proof was accepted")
		}
	})

	t.Run("symlink-parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(realDir, "proof.json")
		if err := WriteAtomic(path, Proof{Schema: Schema}); err != nil {
			t.Fatal(err)
		}
		if _, err := Claim(filepath.Join(root, "link", "proof.json")); err == nil {
			t.Fatal("proof beneath a symlink directory was accepted")
		}
	})
}

func TestNonceIsRandomHex(t *testing.T) {
	one, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	two, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 64 || len(two) != 64 || one == two {
		t.Fatalf("nonces are not distinct 32-byte hex values: %q %q", one, two)
	}
}
