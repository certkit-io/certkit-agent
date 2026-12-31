package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certkit-io/certkit-agent/crypto"
)

const testTag = "v9.9.9"

// newDist makes a dist folder like the one the release workflow assembles:
// the executables in bin, and a checksum file that lists them.
func newDist(t *testing.T) string {
	t.Helper()
	dist := t.TempDir()
	binDir := filepath.Join(dist, "bin")
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	checksums := ""
	for _, name := range requiredExecutables {
		content := []byte("executable " + name)
		if err := os.WriteFile(filepath.Join(binDir, name), content, 0o755); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		checksums += hex.EncodeToString(sum[:]) + "  " + name + "\n"
	}
	checksums += strings.Repeat("d", 64) + "  certkit-agent_windows_amd64.msi\n"
	if err := os.WriteFile(filepath.Join(dist, crypto.ReleaseChecksumFileName), []byte(checksums), 0o644); err != nil {
		t.Fatal(err)
	}
	return dist
}

// useNewReleaseKey makes a key pair, has the agent code trust its public half
// for the length of the test, and returns the private half.
func useNewReleaseKey(t *testing.T) string {
	t.Helper()
	keyPair, err := crypto.CreateNewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	trusted := crypto.ReleasePublicKeys
	crypto.ReleasePublicKeys = []string{keyPair.PublicKey}
	t.Cleanup(func() { crypto.ReleasePublicKeys = trusted })
	return keyPair.PrivateKey
}

func TestSignReleaseWritesASignatureAgentsAccept(t *testing.T) {
	t.Setenv(privateKeyEnv, useNewReleaseKey(t)+"\n")
	dist := newDist(t)

	if err := signRelease(testTag, dist); err != nil {
		t.Fatalf("signRelease: %v", err)
	}

	checksumFile, err := os.ReadFile(filepath.Join(dist, crypto.ReleaseChecksumFileName))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := os.ReadFile(filepath.Join(dist, crypto.ReleaseSignatureFileName))
	if err != nil {
		t.Fatalf("no signature file was written: %v", err)
	}
	if len(signature) != 64 {
		t.Fatalf("signature file is %d bytes, want 64 raw bytes", len(signature))
	}
	if err := crypto.VerifyRelease(crypto.ReleasePublicKeys, testTag, checksumFile, signature); err != nil {
		t.Fatalf("the written signature does not verify: %v", err)
	}
}

// A release that agents or the CertKit app would not accept must fail here,
// before it is uploaded, and must not leave a signature file behind.
func TestSignReleaseRefusesAReleaseThatWouldNotBeAccepted(t *testing.T) {
	cases := []struct {
		name  string
		tag   string
		setup func(t *testing.T, dist string)
	}{
		{"no private key", testTag, func(t *testing.T, dist string) {
			t.Setenv(privateKeyEnv, "")
		}},
		{"a private key that does not decode", testTag, func(t *testing.T, dist string) {
			t.Setenv(privateKeyEnv, "not-a-key")
		}},
		{"a private key the agent does not trust", testTag, func(t *testing.T, dist string) {
			other, err := crypto.CreateNewKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(privateKeyEnv, other.PrivateKey)
		}},
		{"no tag", "", func(t *testing.T, dist string) {}},
		{"no checksum file", testTag, func(t *testing.T, dist string) {
			os.Remove(filepath.Join(dist, crypto.ReleaseChecksumFileName))
		}},
		{"an executable is missing", testTag, func(t *testing.T, dist string) {
			os.Remove(filepath.Join(dist, "bin", "certkit-agent_linux_arm64"))
		}},
		{"an executable changed after the checksums were made", testTag, func(t *testing.T, dist string) {
			os.WriteFile(filepath.Join(dist, "bin", "certkit-agent_linux_amd64"), []byte("something else"), 0o755)
		}},
		{"an executable the checksum file does not list", testTag, func(t *testing.T, dist string) {
			os.WriteFile(filepath.Join(dist, "bin", "certkit-agent_linux_riscv64"), []byte("unlisted"), 0o755)
		}},
		{"an executable the checksum file lists twice", testTag, func(t *testing.T, dist string) {
			path := filepath.Join(dist, crypto.ReleaseChecksumFileName)
			checksums, _ := os.ReadFile(path)
			firstLine := strings.SplitAfter(string(checksums), "\n")[0]
			os.WriteFile(path, append(checksums, []byte(firstLine)...), 0o644)
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(privateKeyEnv, useNewReleaseKey(t))
			dist := newDist(t)
			c.setup(t, dist)

			if err := signRelease(c.tag, dist); err == nil {
				t.Fatalf("signRelease signed a release it must refuse")
			}
			if _, err := os.Stat(filepath.Join(dist, crypto.ReleaseSignatureFileName)); err == nil {
				t.Fatalf("a signature file was written for a refused release")
			}
		})
	}
}

func TestGenerateKeyPairNeverOverwritesAKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release-key.txt")

	if err := generateKeyPair(path); err != nil {
		t.Fatalf("generateKeyPair: %v", err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.DecodePrivateKey(strings.TrimSpace(string(first))); err != nil {
		t.Fatalf("the written private key does not decode: %v", err)
	}

	if err := generateKeyPair(path); err == nil {
		t.Fatalf("generateKeyPair wrote over an existing key file")
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("the existing key file was changed")
	}
}
