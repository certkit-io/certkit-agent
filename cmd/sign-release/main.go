// Command sign-release signs the checksum file of a release. The release
// workflow (.github/workflows/release.yml) runs it; it is not part of the agent.
//
//	sign-release -tag v1.2.3 -dist dist
//
// reads the private key from the AGENT_RELEASE_PRIVATE_KEY environment variable
// and writes dist/certkit-agent_SHA256SUMS.sig. It fails, and writes nothing,
// unless an agent built from this same commit would accept the release.
//
//	sign-release -generate-key release-private-key.txt
//
// makes a new key pair. It is only needed once, and again if the key is ever
// replaced.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/certkit-io/certkit-agent/crypto"
)

const privateKeyEnv = "AGENT_RELEASE_PRIVATE_KEY"

// requiredExecutables are the files agents update themselves to. The CertKit
// app only offers a release that has all of them (AgentExecutables in its
// Agents/AgentVersionCheckService.cs). A published release cannot be changed,
// so one that lacks a file is refused here rather than found out afterwards.
var requiredExecutables = []string{
	"certkit-agent_linux_amd64",
	"certkit-agent_linux_arm64",
	"certkit-agent_windows_amd64.exe",
}

func main() {
	tag := flag.String("tag", "", "release tag to sign, for example v1.2.3")
	distDir := flag.String("dist", "dist", "directory that holds the release files")
	generateKey := flag.String("generate-key", "", "instead of signing: write a new private key to this file and print its public key")
	flag.Parse()

	var err error
	if *generateKey != "" {
		err = generateKeyPair(*generateKey)
	} else {
		err = signRelease(*tag, *distDir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign-release: %v\n", err)
		os.Exit(1)
	}
}

func signRelease(tag string, distDir string) error {
	if tag == "" {
		return fmt.Errorf("-tag is required")
	}

	// The key is only ever read from the environment, and never printed.
	encodedKey := strings.TrimSpace(os.Getenv(privateKeyEnv))
	if encodedKey == "" {
		return fmt.Errorf("%s is not set", privateKeyEnv)
	}
	privateKey, err := crypto.DecodePrivateKey(encodedKey)
	if err != nil {
		return fmt.Errorf("%s: %w", privateKeyEnv, err)
	}

	checksumPath := filepath.Join(distDir, crypto.ReleaseChecksumFileName)
	checksumFile, err := os.ReadFile(checksumPath)
	if err != nil {
		return fmt.Errorf("read checksum file: %w", err)
	}

	signature, err := crypto.SignRelease(privateKey, tag, checksumFile)
	if err != nil {
		return err
	}

	// Check the signature the way an agent built from this commit will. This
	// fails when the secret is not the private half of a key in
	// crypto.ReleasePublicKeys, which would otherwise publish a release that no
	// agent can update to.
	if err := crypto.VerifyRelease(crypto.ReleasePublicKeys, tag, checksumFile, signature); err != nil {
		return fmt.Errorf("the signature made with %s is not accepted by crypto.ReleasePublicKeys: %w", privateKeyEnv, err)
	}

	// Look up every executable the way a self-updating agent will, and compare
	// with the file that is about to be published.
	binDir := filepath.Join(distDir, "bin")
	executables, err := os.ReadDir(binDir)
	if err != nil {
		return fmt.Errorf("list executables: %w", err)
	}
	for _, required := range requiredExecutables {
		if _, err := os.Stat(filepath.Join(binDir, required)); err != nil {
			return fmt.Errorf("%s is not in %s: the CertKit app would not offer this release", required, binDir)
		}
	}
	for _, executable := range executables {
		listed, err := crypto.ReleaseChecksum(checksumFile, executable.Name())
		if err != nil {
			return err
		}
		actual, err := fileSHA256(filepath.Join(binDir, executable.Name()))
		if err != nil {
			return err
		}
		if listed != actual {
			return fmt.Errorf("checksum file lists %s for %s, but the file's SHA-256 is %s", listed, executable.Name(), actual)
		}
		fmt.Printf("verified %s  %s\n", actual, executable.Name())
	}

	signaturePath := filepath.Join(distDir, crypto.ReleaseSignatureFileName)
	if err := os.WriteFile(signaturePath, signature, 0o644); err != nil {
		return fmt.Errorf("write signature: %w", err)
	}
	fmt.Printf("signed release %s: %s\n", tag, signaturePath)
	return nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func generateKeyPair(privateKeyPath string) error {
	keyPair, err := crypto.CreateNewKeyPair()
	if err != nil {
		return err
	}

	// O_EXCL: never overwrite a key that is already there.
	file, err := os.OpenFile(privateKeyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create private key file: %w", err)
	}
	if _, err := file.WriteString(keyPair.PrivateKey + "\n"); err != nil {
		file.Close()
		return fmt.Errorf("write private key file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("write private key file: %w", err)
	}

	fmt.Printf("Public key:  %s\n", keyPair.PublicKey)
	fmt.Printf("Private key: written to %s\n", privateKeyPath)
	fmt.Printf("\n")
	fmt.Printf("1. Store the private key as the %s secret of the GitHub 'release' environment.\n", privateKeyEnv)
	fmt.Printf("2. Keep a backup of it somewhere safe. If it is lost, installed agents can no longer be updated remotely.\n")
	fmt.Printf("3. Delete %s.\n", privateKeyPath)
	fmt.Printf("4. Add the public key to crypto.ReleasePublicKeys (crypto/release.go) and to the CertKit app (Agents/AgentReleaseVerifier.cs).\n")
	return nil
}
