package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Release signing.
//
// The release workflow signs every release once (cmd/sign-release). The CertKit
// app checks the signature before it offers the release as an update, and the
// agent checks it again, on its own, before it replaces its executable.
//
//	signed message: the release tag, one line feed, then the bytes of
//	                certkit-agent_SHA256SUMS.txt exactly as published
//	signature:      certkit-agent_SHA256SUMS.sig, 64 raw bytes (Ed25519)
//
// The checksum file lists the SHA-256 of every release file, so one signature
// covers them all. The tag is part of the message so the files of one release
// cannot be offered under the version of another.
//
// The checksum file is verified as the bytes that were downloaded. It is only
// read for checksums afterwards, and is never trimmed or re-encoded before the
// signature check.

const (
	ReleaseChecksumFileName  = "certkit-agent_SHA256SUMS.txt"
	ReleaseSignatureFileName = "certkit-agent_SHA256SUMS.sig"
)

// ReleasePublicKeys are the Ed25519 public keys (base64url, no padding) that a
// release may be signed with. A release is accepted when any one of them
// verifies its signature. There is normally a single key; a second one is only
// listed while releases move from an old key to a new one.
//
// The private key is the AGENT_RELEASE_PRIVATE_KEY secret of the release
// workflow. The CertKit app carries the same list of public keys
// (Agents/AgentReleaseVerifier.cs); the two have to be changed together.
var ReleasePublicKeys = []string{
	"r4GiL4cYY8qidDdF9AQpLzAniVxood24k2t3cYMvomU",
}

// SignRelease signs a release's checksum file for the given release tag.
func SignRelease(privateKey ed25519.PrivateKey, tag string, checksumFile []byte) ([]byte, error) {
	if !validReleaseTag(tag) {
		return nil, fmt.Errorf("release tag %.80q is not valid", tag)
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key length: %d", len(privateKey))
	}
	if len(checksumFile) == 0 {
		return nil, fmt.Errorf("checksum file is empty")
	}
	return ed25519.Sign(privateKey, releaseSignedMessage(tag, checksumFile)), nil
}

// VerifyRelease checks that signature is a signature over the release tag and
// the checksum file, made with one of publicKeys. It returns nil only when the
// signature is good.
func VerifyRelease(publicKeys []string, tag string, checksumFile []byte, signature []byte) error {
	if !validReleaseTag(tag) {
		return fmt.Errorf("release tag %.80q is not valid", tag)
	}
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("release signature is %d bytes, expected %d", len(signature), ed25519.SignatureSize)
	}
	if len(publicKeys) == 0 {
		return fmt.Errorf("no release public key to verify with")
	}

	message := releaseSignedMessage(tag, checksumFile)
	for _, encoded := range publicKeys {
		publicKey, err := DecodePublicKey(encoded)
		if err != nil {
			return fmt.Errorf("release public key: %w", err)
		}
		if ed25519.Verify(publicKey, message, signature) {
			return nil
		}
	}
	return fmt.Errorf("release signature is not valid for release %s", tag)
}

// ReleaseChecksum returns the SHA-256 (lowercase hex) that a release's checksum
// file lists for fileName. Call it only on a checksum file that VerifyRelease
// has accepted.
//
// The file has one "<sha256 hex>  <file name>" line per release file, as
// written by sha256sum. fileName has to be listed exactly once. Lines for other
// files are not looked at, so a later release can list more files, or carry
// other kinds of lines, without breaking agents that are already installed.
func ReleaseChecksum(checksumFile []byte, fileName string) (string, error) {
	checksum := ""
	entries := 0
	for _, line := range strings.Split(string(checksumFile), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != fileName {
			continue
		}
		checksum = fields[0]
		entries++
	}

	if entries == 0 {
		return "", fmt.Errorf("checksum file has no entry for %s", fileName)
	}
	if entries > 1 {
		return "", fmt.Errorf("checksum file has %d entries for %s", entries, fileName)
	}

	sum, err := hex.DecodeString(checksum)
	if err != nil || len(sum) != sha256.Size {
		return "", fmt.Errorf("checksum file entry for %s is not a SHA-256 checksum", fileName)
	}
	return strings.ToLower(checksum), nil
}

func releaseSignedMessage(tag string, checksumFile []byte) []byte {
	message := make([]byte, 0, len(tag)+1+len(checksumFile))
	message = append(message, tag...)
	message = append(message, '\n')
	message = append(message, checksumFile...)
	return message
}

// validReleaseTag reports whether tag can be the first line of a signed
// message. The message is the tag, a line feed, then the checksum file, so a
// tag must never contain a line feed: one that did could claim the first lines
// of a signed checksum file as part of itself.
//
// The release workflow only produces vMAJOR.MINOR.PATCH with an optional
// -suffix. The check here is on purpose no stricter than "letters, digits and
// . - _ +", so that a later change to the tag format does not leave installed
// agents unable to update.
func validReleaseTag(tag string) bool {
	if len(tag) == 0 || len(tag) > 64 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isPunctuation := c == '.' || c == '-' || c == '_' || c == '+'
		if !isLetter && !isDigit && !isPunctuation {
			return false
		}
	}
	return true
}
