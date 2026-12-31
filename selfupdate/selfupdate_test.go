package selfupdate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certkit-io/certkit-agent/crypto"
)

const (
	testTag        = "v9.9.9"
	testExecutable = "certkit-agent_linux_amd64"
	testReleaseDir = "/github-proxy/certkit-io/certkit-agent/releases/download/" + testTag + "/"
)

// testRelease is a release as a download server would hold it.
type testRelease struct {
	publicKey    string
	executable   []byte
	checksumFile []byte
	signature    []byte
}

// newTestRelease makes a correctly signed release with a new key.
func newTestRelease(t *testing.T) testRelease {
	t.Helper()
	executable := []byte("a genuine certkit-agent executable")
	checksumFile := []byte(
		sha256Hex(executable) + "  " + testExecutable + "\n" +
			strings.Repeat("b", 64) + "  certkit-agent_linux_arm64\n" +
			strings.Repeat("c", 64) + "  certkit-agent_windows_amd64.exe\n")

	publicKey, signature := signTestRelease(t, testTag, checksumFile)
	return testRelease{
		publicKey:    publicKey,
		executable:   executable,
		checksumFile: checksumFile,
		signature:    signature,
	}
}

func signTestRelease(t *testing.T, tag string, checksumFile []byte) (publicKey string, signature []byte) {
	t.Helper()
	keyPair, err := crypto.CreateNewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := keyPair.DecodePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	signature, err = crypto.SignRelease(privateKey, tag, checksumFile)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair.PublicKey, signature
}

func sha256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// serveRelease serves the release's files from testReleaseDir and returns the
// download URL a poll response would carry for the executable. A nil file is
// not served (404), like a release that was published without it.
func serveRelease(t *testing.T, release testRelease) string {
	t.Helper()
	files := map[string][]byte{
		testReleaseDir + testExecutable:                  release.executable,
		testReleaseDir + crypto.ReleaseChecksumFileName:  release.checksumFile,
		testReleaseDir + crypto.ReleaseSignatureFileName: release.signature,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := files[r.URL.Path]
		if content == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(content)
	}))
	t.Cleanup(server.Close)
	return server.URL + testReleaseDir + testExecutable
}

// expectNotInstalled runs downloadSignedRelease and fails the test unless the
// release was refused and nothing at all was left in the download directory.
func expectNotInstalled(t *testing.T, publicKeys []string, version string, downloadURL string, wantError string) {
	t.Helper()
	dir := t.TempDir()
	destPath := filepath.Join(dir, "certkit-agent.new")

	err := downloadSignedRelease(publicKeys, version, downloadURL, testExecutable, destPath)
	if err == nil {
		t.Fatalf("downloadSignedRelease accepted a release it must refuse")
	}
	if !strings.Contains(err.Error(), wantError) {
		t.Fatalf("downloadSignedRelease error = %q, want it to contain %q", err, wantError)
	}

	left, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(left) != 0 {
		t.Fatalf("refused release left %d file(s) behind, first: %s", len(left), left[0].Name())
	}
}

func TestDownloadSignedReleaseInstallsAGenuineRelease(t *testing.T) {
	release := newTestRelease(t)
	downloadURL := serveRelease(t, release)

	destPath := filepath.Join(t.TempDir(), "certkit-agent.new")
	if err := downloadSignedRelease([]string{release.publicKey}, testTag, downloadURL, testExecutable, destPath); err != nil {
		t.Fatalf("downloadSignedRelease: %v", err)
	}

	got, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(release.executable) {
		t.Fatalf("downloaded file is not the release's executable")
	}
}

// The files of a real release are reached through a redirect (the CertKit
// proxy answers each download with one), and the server's URL names the
// executable for the platform the server believes the agent runs on.
func TestDownloadSignedReleaseFollowsRedirectsAndPicksItsOwnExecutable(t *testing.T) {
	release := newTestRelease(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testReleaseDir + testExecutable,
			testReleaseDir + crypto.ReleaseChecksumFileName,
			testReleaseDir + crypto.ReleaseSignatureFileName:
			http.Redirect(w, r, "/assets/"+path.Base(r.URL.Path)+"?token=abc", http.StatusFound)
		case "/assets/" + testExecutable:
			w.Write(release.executable)
		case "/assets/" + crypto.ReleaseChecksumFileName:
			w.Write(release.checksumFile)
		case "/assets/" + crypto.ReleaseSignatureFileName:
			w.Write(release.signature)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	// The URL names the arm64 executable; this "agent" is linux/amd64.
	downloadURL := server.URL + testReleaseDir + "certkit-agent_linux_arm64"

	destPath := filepath.Join(t.TempDir(), "certkit-agent.new")
	if err := downloadSignedRelease([]string{release.publicKey}, testTag, downloadURL, testExecutable, destPath); err != nil {
		t.Fatalf("downloadSignedRelease: %v", err)
	}
	got, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(release.executable) {
		t.Fatalf("downloaded file is not the release's executable for this platform")
	}
}

// The example release that the CertKit app's tests share (see
// crypto/release_test.go), served and installed end to end.
func TestDownloadSignedReleaseAcceptsTheSharedExample(t *testing.T) {
	const (
		publicKey    = "Gn4M7V7nRH13PWZrCWkGC8f99cOXmQuYhEqITw4xtRc"
		tag          = "v9.8.7-rc.1"
		checksumFile = "OTZmMGNlOWY3OTRiZGY3ZWNiOGYyMGZmYjMwZDIyNWYyMDAwYmZmYjY5OTczOGY5YzcwZDYwMzUyNDZlNjZjNCAgY2VydGtpdC1hZ2VudF9saW51eF9hbWQ2NAo3ZGZjZTE5NzdkN2NiYTk0YzY1YWYwZDFhN2RlMWNiZmEwYjZkZWRiZDA0MDllMWJlNzA2NmZiMGRmODAyNTAxICBjZXJ0a2l0LWFnZW50X2xpbnV4X2FybTY0CjFkZGIyODA5YjQxODg3MzExNzRlNjBmOTRjN2NhZTUxN2FiZGJkNzc3MzlmYTI2Y2RkYzcyMTFiYjJhN2NlYTEgIGNlcnRraXQtYWdlbnRfd2luZG93c19hbWQ2NC5leGUKZTFjMjdiZWI1MWU4MGJmMTllNWRhMjE0YTJkY2VkM2M4NmUxNDkyNTZhMWNlYjFjYzZjOTU1MTUwYmY3MmY0MiAgY2VydGtpdC1hZ2VudF93aW5kb3dzX2FtZDY0Lm1zaQo="
		signature    = "1Ze+IkNjFok/Gyd1XZJzxO87f1CH2r9AhkCRsfkznUD6Lj7GGrl/H3LhDC3bqqbUe/+SSb/0oIsR/sSyNCf7CQ=="
		executable   = "certkit-agent test executable linux amd64\n"
	)
	checksumBytes, err := base64.StdEncoding.DecodeString(checksumFile)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}

	downloadURL := serveRelease(t, testRelease{
		executable:   []byte(executable),
		checksumFile: checksumBytes,
		signature:    signatureBytes,
	})

	destPath := filepath.Join(t.TempDir(), "certkit-agent.new")
	if err := downloadSignedRelease([]string{publicKey}, tag, downloadURL, testExecutable, destPath); err != nil {
		t.Fatalf("downloadSignedRelease: %v", err)
	}
	got, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != executable {
		t.Fatalf("downloaded file is not the example executable")
	}
}

// A server that swaps the executable can also send any checksum it likes in the
// poll response. That checksum is not used: the executable has to match the
// signed checksum file.
func TestDownloadSignedReleaseRefusesAModifiedExecutable(t *testing.T) {
	release := newTestRelease(t)
	release.executable = []byte("an executable somebody swapped in")
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "checksum mismatch")
}

// Swapping the executable and rewriting the checksum file to match it does not
// help either: the checksum file no longer matches the signature.
func TestDownloadSignedReleaseRefusesARewrittenChecksumFile(t *testing.T) {
	release := newTestRelease(t)
	release.executable = []byte("an executable somebody swapped in")
	release.checksumFile = []byte(sha256Hex(release.executable) + "  " + testExecutable + "\n")
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "release signature is not valid")
}

// A release from before releases were signed has no signature file.
func TestDownloadSignedReleaseRefusesAnUnsignedRelease(t *testing.T) {
	release := newTestRelease(t)
	release.signature = nil
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "fetch release signature")
}

func TestDownloadSignedReleaseRefusesAReleaseWithoutChecksumFile(t *testing.T) {
	release := newTestRelease(t)
	release.checksumFile = nil
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "fetch release checksum file")
}

func TestDownloadSignedReleaseRefusesABadSignature(t *testing.T) {
	release := newTestRelease(t)
	release.signature[5] ^= 0x01
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "release signature is not valid")
}

func TestDownloadSignedReleaseRefusesASignatureOfTheWrongSize(t *testing.T) {
	release := newTestRelease(t)
	release.signature = append(release.signature, 0)
	downloadURL := serveRelease(t, release)
	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "larger than 64 bytes")

	release = newTestRelease(t)
	release.signature = release.signature[:63]
	downloadURL = serveRelease(t, release)
	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "release signature is 63 bytes")
}

func TestDownloadSignedReleaseRefusesAnotherKey(t *testing.T) {
	release := newTestRelease(t)
	downloadURL := serveRelease(t, release)

	otherKeyPair, err := crypto.CreateNewKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	expectNotInstalled(t, []string{otherKeyPair.PublicKey}, testTag, downloadURL, "release signature is not valid")
	expectNotInstalled(t, nil, testTag, downloadURL, "no release public key")
}

// A genuine, signed release offered under another release's version is refused:
// the signature covers the tag.
func TestDownloadSignedReleaseRefusesAnotherVersionsFiles(t *testing.T) {
	release := newTestRelease(t)
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, "v10.0.0", downloadURL, "release signature is not valid")
	expectNotInstalled(t, []string{release.publicKey}, testTag+"\n", downloadURL, "is not valid")
}

func TestDownloadSignedReleaseRefusesWhenItsExecutableIsNotListedOnce(t *testing.T) {
	// Signed, but without an entry for this platform.
	release := newTestRelease(t)
	release.checksumFile = []byte(strings.Repeat("b", 64) + "  certkit-agent_linux_arm64\n")
	release.publicKey, release.signature = signTestRelease(t, testTag, release.checksumFile)
	downloadURL := serveRelease(t, release)
	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "no entry for "+testExecutable)

	// Signed, but with two entries for this platform.
	release = newTestRelease(t)
	release.checksumFile = append(release.checksumFile, []byte(sha256Hex(release.executable)+"  "+testExecutable+"\n")...)
	release.publicKey, release.signature = signTestRelease(t, testTag, release.checksumFile)
	downloadURL = serveRelease(t, release)
	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "2 entries for "+testExecutable)
}

func TestDownloadSignedReleaseRefusesAnOversizedChecksumFile(t *testing.T) {
	release := newTestRelease(t)
	release.checksumFile = append(release.checksumFile, []byte(strings.Repeat("#", maxChecksumFileSize))...)
	release.publicKey, release.signature = signTestRelease(t, testTag, release.checksumFile)
	downloadURL := serveRelease(t, release)

	expectNotInstalled(t, []string{release.publicKey}, testTag, downloadURL, "file is larger than")
}

func TestReleaseDirectoryURL(t *testing.T) {
	cases := []struct {
		downloadURL string
		want        string // empty: an error is expected
	}{
		{
			"https://app.certkit.io/github-proxy/certkit-io/certkit-agent/releases/download/v1.2.3/certkit-agent_linux_amd64",
			"https://app.certkit.io/github-proxy/certkit-io/certkit-agent/releases/download/v1.2.3/",
		},
		{
			"https://github.com/certkit-io/certkit-agent/releases/download/v1.2.3-rc.1/certkit-agent_windows_amd64.exe",
			"https://github.com/certkit-io/certkit-agent/releases/download/v1.2.3-rc.1/",
		},
		{"http://127.0.0.1:8080/files/v1.2.3/agent?token=a/b#frag", "http://127.0.0.1:8080/files/v1.2.3/"},
		{"https://example.com/agent", "https://example.com/"},
		{"https://example.com", ""},
		{"certkit-agent_linux_amd64", ""},
		{"/releases/download/v1.2.3/certkit-agent_linux_amd64", ""},
		{"", ""},
	}

	for _, c := range cases {
		got, err := releaseDirectoryURL(c.downloadURL)
		if c.want == "" {
			if err == nil {
				t.Errorf("releaseDirectoryURL(%q) = %q, want an error", c.downloadURL, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("releaseDirectoryURL(%q): %v", c.downloadURL, err)
			continue
		}
		if got != c.want {
			t.Errorf("releaseDirectoryURL(%q) = %q, want %q", c.downloadURL, got, c.want)
		}
	}
}

// The names scripts/build.sh gives the released executables.
func TestReleaseExecutableNameIsAReleasedFileName(t *testing.T) {
	name := releaseExecutableName()
	if !strings.HasPrefix(name, "certkit-agent_") || strings.ContainsAny(name, "/\\ ") {
		t.Fatalf("releaseExecutableName() = %q", name)
	}
	released := []string{"certkit-agent_linux_amd64", "certkit-agent_linux_arm64", "certkit-agent_windows_amd64.exe"}
	for _, r := range released {
		if name == r {
			return
		}
	}
	t.Skipf("%s is not a platform that releases are built for", name)
}

// A pending update whose release cannot be verified must leave the running
// executable alone, drop the request and report that no restart is needed.
func TestHandleUpdateIfNeededKeepsTheRunningExecutableWhenTheReleaseIsUnsigned(t *testing.T) {
	release := newTestRelease(t)
	release.signature = nil
	// The name in the URL does not matter: the agent asks for its own platform's
	// executable, and the signature is fetched (and found missing) before that.
	downloadURL := serveRelease(t, release)

	exe, err := resolveExecutablePath()
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}

	pendingUpdate = nil
	SignalUpdateAvailable("v1.0.0", testTag, downloadURL)
	if pendingUpdate == nil {
		t.Fatalf("SignalUpdateAvailable did not queue the update")
	}

	if HandleUpdateIfNeeded("") {
		t.Fatalf("HandleUpdateIfNeeded asked for a restart after an unverified update")
	}
	if pendingUpdate != nil {
		t.Fatalf("the failed update is still pending")
	}

	after, err := os.Stat(exe)
	if err != nil {
		t.Fatalf("the running executable is gone: %v", err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("the running executable was changed")
	}
	staged, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), "certkit-agent.new*"))
	if len(staged) != 0 {
		t.Fatalf("a staged download was left behind: %v", staged)
	}
}

func TestSignalUpdateAvailableSkipsTheRunningVersion(t *testing.T) {
	pendingUpdate = nil
	SignalUpdateAvailable("v1.2.3", "v1.2.3", "https://example.com/v1.2.3/certkit-agent_linux_amd64")
	if pendingUpdate != nil {
		t.Fatalf("an update to the version already running was queued")
	}

	SignalUpdateAvailable("v1.2.3", "", "https://example.com/v1.2.3/certkit-agent_linux_amd64")
	SignalUpdateAvailable("v1.2.3", "v1.2.4", "")
	if pendingUpdate != nil {
		t.Fatalf("an update without a version or a download URL was queued")
	}

	// An older release is still accepted when the server asks for it.
	SignalUpdateAvailable("v1.2.3", "v1.2.2", "https://example.com/v1.2.2/certkit-agent_linux_amd64")
	if pendingUpdate == nil || pendingUpdate.Version != "v1.2.2" {
		t.Fatalf("an update to an older version was not queued")
	}
	pendingUpdate = nil
}
