package selfupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/certkit-io/certkit-agent/api"
	"github.com/certkit-io/certkit-agent/crypto"
	"github.com/certkit-io/certkit-agent/utils"
)

const (
	// releaseFileTimeout caps the download of a release's checksum file or
	// signature. Both are tiny.
	releaseFileTimeout = 30 * time.Second

	// maxChecksumFileSize caps how much of a release's checksum file is read.
	// The real file is a few hundred bytes.
	maxChecksumFileSize = 64 * 1024
)

// pendingUpdate holds the in-memory update signal from the server.
// Set by SignalUpdateAvailable, consumed by HandleUpdateIfNeeded.
var pendingUpdate *updateSignal

type updateSignal struct {
	Version     string
	DownloadURL string
}

// SignalUpdateAvailable stores an update signal in memory. Called from
// PollForConfiguration when the server includes update_available in the response.
func SignalUpdateAvailable(currentVersion, version, downloadURL string) {
	version = strings.TrimSpace(version)
	if version == "" || downloadURL == "" {
		return
	}
	if version == currentVersion {
		return
	}
	if pendingUpdate != nil && pendingUpdate.Version == version {
		return
	}

	pendingUpdate = &updateSignal{
		Version:     version,
		DownloadURL: downloadURL,
	}
	log.Printf("Self-update: version %s available, queued for update", version)
}

// HandleUpdateIfNeeded checks for a pending update signal and, if present,
// downloads the release, verifies its signature, and replaces the binary.
// Returns true if the caller should trigger a restart.
//
// A release that cannot be verified is never installed: the running binary
// stays in place and the failure is logged and reported to CertKit.
func HandleUpdateIfNeeded(configPath string) bool {
	if pendingUpdate == nil {
		return false
	}
	signal := pendingUpdate
	pendingUpdate = nil

	if utils.IsContainerEnvironment() {
		log.Printf("Running in container, skipping self-update to %s", signal.Version)
		return false
	}

	log.Printf("Self-update: downloading version %s", signal.Version)

	exe, err := resolveExecutablePath()
	if err != nil {
		log.Printf("Self-update: %v", err)
		return false
	}

	ext := filepath.Ext(exe)
	stagingPath := filepath.Join(filepath.Dir(exe), "certkit-agent.new"+ext)

	if err := downloadSignedRelease(crypto.ReleasePublicKeys, signal.Version, signal.DownloadURL, releaseExecutableName(), stagingPath); err != nil {
		os.Remove(stagingPath)
		message := fmt.Sprintf("Self-update to %s was not installed, the agent keeps running its current version: %v", signal.Version, err)
		log.Print(message)
		// Reporting is fire-and-forget, like the agent's other error reports.
		_ = api.ReportAgentError(message, "", "")
		return false
	}

	log.Printf("Self-update: release signature and download verified, replacing binary")

	if err := replaceBinary(stagingPath); err != nil {
		log.Printf("Self-update: binary replacement failed: %v", err)
		os.Remove(stagingPath)
		return false
	}

	log.Printf("Self-update: binary replaced, restart required")
	return true
}

// --- Signed release ---

// releaseExecutableName is the name this agent's executable has in a release,
// taken from the platform the running agent was built for (scripts/build.sh
// names the files). The agent never takes the name from the server, so it
// cannot be handed another platform's executable.
func releaseExecutableName() string {
	name := "certkit-agent_" + runtime.GOOS + "_" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// downloadSignedRelease downloads executableName of the release called version
// to destPath. It returns an error, and leaves nothing at destPath, unless:
//
//  1. the release's checksum file carries a valid signature for this exact
//     version, made with one of publicKeys, and
//  2. the downloaded executable has the SHA-256 the signed checksum file lists
//     for executableName.
//
// downloadURL is the URL the server sent for the executable. The checksum file,
// its signature and the executable are all fetched from the directory of that
// URL, which is the release's own versioned download directory. Where the files
// come from does not have to be trusted: a server (or anything in between) that
// sends other files cannot produce the signature.
func downloadSignedRelease(publicKeys []string, version, downloadURL, executableName, destPath string) error {
	releaseDir, err := releaseDirectoryURL(downloadURL)
	if err != nil {
		return err
	}

	checksumFile, err := fetchReleaseFile(releaseDir+crypto.ReleaseChecksumFileName, maxChecksumFileSize)
	if err != nil {
		return fmt.Errorf("fetch release checksum file %s: %w", crypto.ReleaseChecksumFileName, err)
	}
	signature, err := fetchReleaseFile(releaseDir+crypto.ReleaseSignatureFileName, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("fetch release signature %s: %w", crypto.ReleaseSignatureFileName, err)
	}

	// The signature is checked over the checksum file exactly as downloaded,
	// before anything in the file is used.
	if err := crypto.VerifyRelease(publicKeys, version, checksumFile, signature); err != nil {
		return err
	}

	expectedSHA256, err := crypto.ReleaseChecksum(checksumFile, executableName)
	if err != nil {
		return err
	}

	return downloadAndVerify(releaseDir+executableName, expectedSHA256, destPath)
}

// releaseDirectoryURL returns downloadURL without its last path segment (and
// without any query), ending in a slash.
func releaseDirectoryURL(downloadURL string) (string, error) {
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		return "", fmt.Errorf("parse download URL: %w", err)
	}
	lastSlash := strings.LastIndex(parsed.Path, "/")
	if parsed.Host == "" || lastSlash < 0 {
		return "", fmt.Errorf("download URL %.200q does not point at a release file", downloadURL)
	}

	directory := url.URL{
		Scheme: parsed.Scheme,
		Host:   parsed.Host,
		Path:   parsed.Path[:lastSlash+1],
	}
	return directory.String(), nil
}

// fetchReleaseFile downloads a small release file into memory. A file larger
// than maxSize is an error; it is not read to the end.
func fetchReleaseFile(fileURL string, maxSize int64) ([]byte, error) {
	client := &http.Client{Timeout: releaseFileTimeout}
	req, err := http.NewRequest(http.MethodGet, fileURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "certkit-agent")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	// One byte more than the limit is read, to tell a file of exactly maxSize
	// from a larger one.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read download: %w", err)
	}
	if int64(len(body)) > maxSize {
		return nil, fmt.Errorf("file is larger than %d bytes", maxSize)
	}
	return body, nil
}

// --- Download ---

func downloadAndVerify(url, expectedSHA256, destPath string) error {
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if expectedSHA256 == "" {
		return fmt.Errorf("expected SHA256 checksum is empty")
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create download directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".certkit-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpPath)
	}

	client := &http.Client{Timeout: 5 * time.Minute}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		cleanup()
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "certkit-agent")

	resp, err := client.Do(req)
	if err != nil {
		cleanup()
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		cleanup()
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hasher), resp.Body); err != nil {
		cleanup()
		return fmt.Errorf("write download: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}

	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != expectedSHA256 {
		os.Remove(tmpPath)
		return fmt.Errorf("checksum mismatch: expected %s, got %s", expectedSHA256, actual)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("move download to destination: %w", err)
	}
	return nil
}

// --- Helpers ---

func resolveExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("determine executable path: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("resolve symlinks: %w", err)
	}
	return exe, nil
}
