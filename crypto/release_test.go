package crypto

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// A signed release made once with a throwaway key. The CertKit app's tests
// (Tests/AgentReleaseVerifierTests.cs) carry the same values, so the Go and C#
// verifiers are held to the same bytes. The checksum file and the signature are
// kept as base64 so that line-ending conversion can never change them.
const (
	testReleasePublicKey      = "Gn4M7V7nRH13PWZrCWkGC8f99cOXmQuYhEqITw4xtRc"
	testReleaseOtherPublicKey = "ZHIAGY_ZMd0Jig80y8YQe_HUPREQMyQBi3n6FlTvtRY"
	testReleaseTag            = "v9.8.7-rc.1"
	testReleaseChecksumFile   = "OTZmMGNlOWY3OTRiZGY3ZWNiOGYyMGZmYjMwZDIyNWYyMDAwYmZmYjY5OTczOGY5YzcwZDYwMzUyNDZlNjZjNCAgY2VydGtpdC1hZ2VudF9saW51eF9hbWQ2NAo3ZGZjZTE5NzdkN2NiYTk0YzY1YWYwZDFhN2RlMWNiZmEwYjZkZWRiZDA0MDllMWJlNzA2NmZiMGRmODAyNTAxICBjZXJ0a2l0LWFnZW50X2xpbnV4X2FybTY0CjFkZGIyODA5YjQxODg3MzExNzRlNjBmOTRjN2NhZTUxN2FiZGJkNzc3MzlmYTI2Y2RkYzcyMTFiYjJhN2NlYTEgIGNlcnRraXQtYWdlbnRfd2luZG93c19hbWQ2NC5leGUKZTFjMjdiZWI1MWU4MGJmMTllNWRhMjE0YTJkY2VkM2M4NmUxNDkyNTZhMWNlYjFjYzZjOTU1MTUwYmY3MmY0MiAgY2VydGtpdC1hZ2VudF93aW5kb3dzX2FtZDY0Lm1zaQo="
	testReleaseSignature      = "1Ze+IkNjFok/Gyd1XZJzxO87f1CH2r9AhkCRsfkznUD6Lj7GGrl/H3LhDC3bqqbUe/+SSb/0oIsR/sSyNCf7CQ=="

	// What the checksum file above lists for certkit-agent_linux_amd64.
	testReleaseLinuxAmd64SHA256 = "96f0ce9f794bdf7ecb8f20ffb30d225f2000bffb699738f9c70d6035246e66c4"
)

func decodeTestBase64(t *testing.T, encoded string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode test data: %v", err)
	}
	return decoded
}

// TestReleasePublicKeysAreUsable guards the keys that every release is checked
// against. An agent built with no key, or with a key that does not decode,
// rejects every update and can then only be updated by hand.
func TestReleasePublicKeysAreUsable(t *testing.T) {
	if len(ReleasePublicKeys) == 0 {
		t.Fatalf("ReleasePublicKeys is empty: an agent built like this can never update itself")
	}
	for i, encoded := range ReleasePublicKeys {
		if _, err := DecodePublicKey(encoded); err != nil {
			t.Fatalf("ReleasePublicKeys[%d]: %v", i, err)
		}
		for j := range i {
			if ReleasePublicKeys[j] == encoded {
				t.Fatalf("ReleasePublicKeys[%d] repeats ReleasePublicKeys[%d]", i, j)
			}
		}
	}
}

func TestVerifyReleaseAcceptsTheSharedExample(t *testing.T) {
	checksumFile := decodeTestBase64(t, testReleaseChecksumFile)
	signature := decodeTestBase64(t, testReleaseSignature)

	if err := VerifyRelease([]string{testReleasePublicKey}, testReleaseTag, checksumFile, signature); err != nil {
		t.Fatalf("VerifyRelease rejected the example release: %v", err)
	}

	// While releases move to a new key, either listed key is accepted.
	if err := VerifyRelease([]string{testReleaseOtherPublicKey, testReleasePublicKey}, testReleaseTag, checksumFile, signature); err != nil {
		t.Fatalf("VerifyRelease rejected the example release with two keys listed: %v", err)
	}

	checksum, err := ReleaseChecksum(checksumFile, "certkit-agent_linux_amd64")
	if err != nil {
		t.Fatalf("ReleaseChecksum: %v", err)
	}
	if checksum != testReleaseLinuxAmd64SHA256 {
		t.Fatalf("ReleaseChecksum = %s, want %s", checksum, testReleaseLinuxAmd64SHA256)
	}
}

func TestVerifyReleaseRejects(t *testing.T) {
	checksumFile := decodeTestBase64(t, testReleaseChecksumFile)
	signature := decodeTestBase64(t, testReleaseSignature)
	keys := []string{testReleasePublicKey}

	flippedSignature := bytes.Clone(signature)
	flippedSignature[10] ^= 0x01

	flippedFile := bytes.Clone(checksumFile)
	flippedFile[0] ^= 0x01

	cases := []struct {
		name         string
		keys         []string
		tag          string
		checksumFile []byte
		signature    []byte
	}{
		{"another release's tag", keys, "v9.8.8", checksumFile, signature},
		{"tag without its suffix", keys, "v9.8.7", checksumFile, signature},
		{"tag with another suffix", keys, "v9.8.7-rc.2", checksumFile, signature},
		{"tag without the v", keys, "9.8.7-rc.1", checksumFile, signature},
		{"tag in another case", keys, "V9.8.7-RC.1", checksumFile, signature},
		{"empty tag", keys, "", checksumFile, signature},
		{"tag with a trailing line feed", keys, testReleaseTag + "\n", checksumFile, signature},
		{"tag with a space", keys, testReleaseTag + " ", checksumFile, signature},
		{"one byte of the file changed", keys, testReleaseTag, flippedFile, signature},
		{"file with a line appended", keys, testReleaseTag, append(bytes.Clone(checksumFile), []byte("00  extra\n")...), signature},
		{"file without its last line feed", keys, testReleaseTag, checksumFile[:len(checksumFile)-1], signature},
		{"file with CRLF line endings", keys, testReleaseTag, bytes.ReplaceAll(checksumFile, []byte("\n"), []byte("\r\n")), signature},
		{"empty file", keys, testReleaseTag, nil, signature},
		{"a key that did not sign it", []string{testReleaseOtherPublicKey}, testReleaseTag, checksumFile, signature},
		{"no keys", nil, testReleaseTag, checksumFile, signature},
		{"a key that does not decode", []string{"not-a-key"}, testReleaseTag, checksumFile, signature},
		{"one bit of the signature changed", keys, testReleaseTag, checksumFile, flippedSignature},
		{"missing signature", keys, testReleaseTag, checksumFile, nil},
		{"signature cut short", keys, testReleaseTag, checksumFile, signature[:63]},
		{"signature with a byte appended", keys, testReleaseTag, checksumFile, append(bytes.Clone(signature), 0)},
		{"signature of zeros", keys, testReleaseTag, checksumFile, make([]byte, 64)},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := VerifyRelease(c.keys, c.tag, c.checksumFile, c.signature); err == nil {
				t.Fatalf("VerifyRelease accepted a release it must reject")
			}
		})
	}
}

// The signed message is the tag, a line feed, then the checksum file. A tag
// that could contain a line feed would let the first line of a signed checksum
// file be passed off as part of the tag, dropping that line from the file.
func TestVerifyReleaseTagCannotTakeLinesFromTheChecksumFile(t *testing.T) {
	keyPair, err := CreateNewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := keyPair.DecodePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	firstLine := strings.Repeat("a", 64) + "  certkit-agent_linux_amd64"
	rest := strings.Repeat("b", 64) + "  certkit-agent_linux_arm64\n"
	signature, err := SignRelease(privateKey, "v1.0.0", []byte(firstLine+"\n"+rest))
	if err != nil {
		t.Fatal(err)
	}

	// Same signed bytes, split at a different line feed.
	if err := VerifyRelease([]string{keyPair.PublicKey}, "v1.0.0\n"+firstLine, []byte(rest), signature); err == nil {
		t.Fatalf("VerifyRelease accepted a tag that takes a line from the checksum file")
	}
}

func TestSignRelease(t *testing.T) {
	keyPair, err := CreateNewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := keyPair.DecodePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	checksumFile := []byte(strings.Repeat("a", 64) + "  certkit-agent_linux_amd64\n")

	for _, tag := range []string{"v1.2.3", "v1.2.3-rc.1", "v10.20.30-msi-alpha"} {
		signature, err := SignRelease(privateKey, tag, checksumFile)
		if err != nil {
			t.Fatalf("SignRelease(%s): %v", tag, err)
		}
		if len(signature) != 64 {
			t.Fatalf("SignRelease(%s) made a %d byte signature, want 64", tag, len(signature))
		}
		if err := VerifyRelease([]string{keyPair.PublicKey}, tag, checksumFile, signature); err != nil {
			t.Fatalf("VerifyRelease(%s) after SignRelease: %v", tag, err)
		}
	}

	if _, err := SignRelease(privateKey, "v1.2.3\n", checksumFile); err == nil {
		t.Fatalf("SignRelease signed a tag with a line feed in it")
	}
	if _, err := SignRelease(privateKey, "", checksumFile); err == nil {
		t.Fatalf("SignRelease signed an empty tag")
	}
	if _, err := SignRelease(privateKey, "v1.2.3", nil); err == nil {
		t.Fatalf("SignRelease signed an empty checksum file")
	}
	if _, err := SignRelease(privateKey[:32], "v1.2.3", checksumFile); err == nil {
		t.Fatalf("SignRelease signed with a private key of the wrong length")
	}
}

func TestReleaseChecksum(t *testing.T) {
	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("b", 64)

	cases := []struct {
		name         string
		checksumFile string
		fileName     string
		want         string // empty: an error is expected
	}{
		{"listed once", sumA + "  certkit-agent_linux_amd64\n" + sumB + "  certkit-agent_linux_arm64\n", "certkit-agent_linux_arm64", sumB},
		{"last line without a line feed", sumA + "  certkit-agent_linux_amd64", "certkit-agent_linux_amd64", sumA},
		{"CRLF line endings", sumA + "  certkit-agent_linux_amd64\r\n", "certkit-agent_linux_amd64", sumA},
		{"upper case checksum", strings.ToUpper(sumA) + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", sumA},
		{"other kinds of lines are skipped", "# comment\n\n" + sumA + "  certkit-agent_linux_amd64\nnot a checksum line at all\n", "certkit-agent_linux_amd64", sumA},
		{"exe and msi are different files", sumA + "  certkit-agent_windows_amd64.exe\n" + sumB + "  certkit-agent_windows_amd64.msi\n", "certkit-agent_windows_amd64.exe", sumA},

		{"not listed", sumA + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_arm64", ""},
		{"empty file", "", "certkit-agent_linux_amd64", ""},
		{"listed twice", sumA + "  certkit-agent_linux_amd64\n" + sumB + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
		{"listed twice with the same checksum", sumA + "  certkit-agent_linux_amd64\n" + sumA + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
		{"a longer name is not a match", sumA + "  certkit-agent_linux_amd64.sig\n", "certkit-agent_linux_amd64", ""},
		{"a name in a folder is not a match", sumA + "  bin/certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
		{"checksum too short", strings.Repeat("a", 62) + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
		{"checksum too long", strings.Repeat("a", 66) + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
		{"checksum not hex", strings.Repeat("g", 64) + "  certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
		{"name without a checksum", "certkit-agent_linux_amd64\n", "certkit-agent_linux_amd64", ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ReleaseChecksum([]byte(c.checksumFile), c.fileName)
			if c.want == "" {
				if err == nil {
					t.Fatalf("ReleaseChecksum = %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReleaseChecksum: %v", err)
			}
			if got != c.want {
				t.Fatalf("ReleaseChecksum = %q, want %q", got, c.want)
			}
		})
	}
}
