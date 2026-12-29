package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certkit-io/certkit-agent/api"
	"github.com/certkit-io/certkit-agent/config"
	"github.com/certkit-io/certkit-agent/utils"
)

func timePtr(t time.Time) *time.Time { return &t }

var (
	baseTime = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	newTime  = baseTime.Add(time.Hour)
)

func assertConfigChange(t *testing.T, result map[string]ConfigChange, id string, wantChanged, wantFormatChanged bool, wantStaleFiles []string) {
	t.Helper()
	change, exists := result[id]
	if !exists {
		t.Fatalf("expected entry for config %q in result map, got none", id)
	}
	if change.Changed != wantChanged {
		t.Fatalf("Changed = %v, want %v", change.Changed, wantChanged)
	}
	if change.FormatChanged != wantFormatChanged {
		t.Fatalf("FormatChanged = %v, want %v", change.FormatChanged, wantFormatChanged)
	}
	if !slices.Equal(change.StaleFiles, wantStaleFiles) {
		t.Fatalf("StaleFiles = %v, want %v", change.StaleFiles, wantStaleFiles)
	}
}

func TestDetectChangedConfigs_NoChangeWhenDatesAndSha1Match(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", AllInOne: true, PemDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", AllInOne: true, PemDestination: "/a.pem"},
		},
	)
	assertConfigChange(t, result, "a", false, false, nil)
}

func TestDetectChangedConfigs_NewConfigHasNoPreviousEntry(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), PemDestination: "/a.pem"},
		},
	)
	assertConfigChange(t, result, "a", true, false, nil)
}

func TestDetectChangedConfigs_ConfigChangedButFormatUnchanged(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", AllInOne: true, PemDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), LatestCertificateSha1: "def", AllInOne: true, PemDestination: "/a.pem"},
		},
	)
	assertConfigChange(t, result, "a", true, false, nil)
}

func TestDetectChangedConfigs_AllInOneSwitchedToPEMKey(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: true, PemDestination: "/a.pem", KeyDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key"},
		},
	)
	// Old key dest "/a.pem" is still active as PEM destination, not stale.
	assertConfigChange(t, result, "a", true, true, nil)
}

func TestDetectChangedConfigs_PEMKeySwitchedToAllInOne(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: true, PemDestination: "/a.pem", KeyDestination: "/a.pem"},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/a.key"})
}

func TestDetectChangedConfigs_PEMChainKeySwitchedToPEMKey(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key", ChainDestination: "/a.chain"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key", ChainDestination: ""},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/a.chain"})
}

func TestDetectChangedConfigs_PEMDestinationPathChanged(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: true, PemDestination: "/old.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: true, PemDestination: "/new.pem"},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/old.pem"})
}

func TestDetectChangedConfigs_PEMChainKeySwitchedToAllInOne(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key", ChainDestination: "/a.chain"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: true, PemDestination: "/a.pem", KeyDestination: "/a.pem", ChainDestination: ""},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/a.key", "/a.chain"})
}

func TestDetectChangedConfigs_Sha1ChangedTriggersChange(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", PemDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "def", PemDestination: "/a.pem"},
		},
	)
	assertConfigChange(t, result, "a", true, false, nil)
}

func TestDetectChangedConfigs_PEMKeySwitchedToPEMChainKey(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key", ChainDestination: "/a.chain"},
		},
	)
	assertConfigChange(t, result, "a", true, true, nil)
}

func TestDetectChangedConfigs_KeyDestinationPathChanged(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/old.key"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/new.key"},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/old.key"})
}

func TestDetectChangedConfigs_ChainDestinationPathChanged(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key", ChainDestination: "/old.chain"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key", ChainDestination: "/new.chain"},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/old.chain"})
}

func TestDetectChangedConfigs_WindowsCertStoreSkipsStaleFileLogic(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), ConfigType: "iis", PemDestination: "OldSite:443", KeyDestination: "/old.key"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), ConfigType: "iis", PemDestination: "NewSite:443", KeyDestination: "/new.key"},
		},
	)
	assertConfigChange(t, result, "a", true, true, nil)
}

func TestDetectChangedConfigs_JKSOnlyTracksPEMDestination(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), ConfigType: "jks", PemDestination: "/a.jks", KeyDestination: "/old.pass", ChainDestination: "/old.chain"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), ConfigType: "jks", PemDestination: "/a.jks", KeyDestination: "/new.pass", ChainDestination: "/new.chain"},
		},
	)
	// Key/chain changes ignored for JKS, PEM path unchanged.
	assertConfigChange(t, result, "a", true, true, nil)
}

func TestDetectChangedConfigs_JKSWithPEMDestinationChanged(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), ConfigType: "jks", PemDestination: "/old.jks"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), ConfigType: "jks", PemDestination: "/new.jks"},
		},
	)
	assertConfigChange(t, result, "a", true, true, []string{"/old.jks"})
}

func TestDetectChangedConfigs_FormatChangedButDatesAndSha1Unchanged(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", AllInOne: true, PemDestination: "/a.pem", KeyDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", AllInOne: false, PemDestination: "/a.pem", KeyDestination: "/a.key"},
		},
	)
	// Old key dest "/a.pem" is still active as PEM destination.
	assertConfigChange(t, result, "a", false, true, nil)
}

func TestDetectChangedConfigs_IsPfxToggledTriggersFormatChange(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), IsPfx: false, PemDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LastConfigurationUpdateDate: timePtr(newTime), IsPfx: true, PemDestination: "/a.pem"},
		},
	)
	assertConfigChange(t, result, "a", true, true, nil)
}

func TestDetectChangedConfigs_EmptyIncomingListReturnsEmptyMap(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", PemDestination: "/a.pem"},
		},
		[]config.CertificateConfiguration{},
	)
	if len(result) != 0 {
		t.Fatalf("expected empty map for empty incoming, got %d entries", len(result))
	}
}

func TestPreserveUnresolvedStatuses_PreservesUpdateCommandFailure(t *testing.T) {
	incoming := []config.CertificateConfiguration{
		{Id: "a", LastStatus: statusSynced},
	}

	preserveUnresolvedStatuses(
		[]config.CertificateConfiguration{
			{Id: "a", LastStatus: statusErrorUpdateCmd},
		},
		incoming,
	)

	if incoming[0].LastStatus != statusErrorUpdateCmd {
		t.Fatalf("LastStatus = %q, want %q", incoming[0].LastStatus, statusErrorUpdateCmd)
	}
}

func TestPreserveUnresolvedStatuses_DoesNotPreserveSynced(t *testing.T) {
	incoming := []config.CertificateConfiguration{
		{Id: "a", LastStatus: ""},
	}

	preserveUnresolvedStatuses(
		[]config.CertificateConfiguration{
			{Id: "a", LastStatus: statusSynced},
		},
		incoming,
	)

	if incoming[0].LastStatus != "" {
		t.Fatalf("LastStatus = %q, want empty", incoming[0].LastStatus)
	}
}

func TestApplyLockedConfigUpdates_RenewalClearsSyncedStatus(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "abc", LastStatus: statusSynced},
		},
	}

	result := applyLockedConfigUpdates([]config.CertificateConfiguration{
		{Id: "a", LatestCertificateSha1: "def"},
	})

	assertConfigChange(t, result, "a", true, false, nil)
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != "" {
		t.Fatalf("LastStatus = %q, want empty (SYNCED must reset so the post-renewal report isn't suppressed)", got)
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LatestCertificateSha1; got != "def" {
		t.Fatalf("LatestCertificateSha1 = %q, want %q", got, "def")
	}
}

func TestApplyLockedConfigUpdates_RenewalPreservesUnresolvedStatus(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	for _, status := range []string{statusErrorUpdateCmd, statusWaitingWindow} {
		config.CurrentConfig = config.Config{
			CertificateConfigurations: []config.CertificateConfiguration{
				{Id: "a", LatestCertificateSha1: "abc", LastStatus: status},
			},
		}

		result := applyLockedConfigUpdates([]config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "def"},
		})

		assertConfigChange(t, result, "a", true, false, nil)
		if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != status {
			t.Fatalf("LastStatus = %q, want %q preserved", got, status)
		}
	}
}

func TestApplyLockedConfigUpdates_NoSha1ChangeLeavesStatusAlone(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "abc", LastStatus: statusSynced},
		},
	}

	result := applyLockedConfigUpdates([]config.CertificateConfiguration{
		{Id: "a", LatestCertificateSha1: "abc"},
	})

	if len(result) != 0 {
		t.Fatalf("len(result) = %d, want 0", len(result))
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusSynced {
		t.Fatalf("LastStatus = %q, want %q", got, statusSynced)
	}
}

func TestIsUnresolvedStatus(t *testing.T) {
	unresolved := []string{
		statusErrorUpdateCmd,
		statusWaitingWindow,
		statusErrorGetCert,
		statusErrorWriteCert,
		statusErrorGeneral,
	}

	for _, status := range unresolved {
		if !isUnresolvedStatus(status) {
			t.Fatalf("isUnresolvedStatus(%q) = false, want true", status)
		}
	}

	for _, status := range []string{"", statusSynced} {
		if isUnresolvedStatus(status) {
			t.Fatalf("isUnresolvedStatus(%q) = true, want false", status)
		}
	}
}

func TestIsPendingWorkStatus(t *testing.T) {
	if !isPendingWorkStatus(statusWaitingWindow) {
		t.Fatalf("isPendingWorkStatus(%q) = false, want true", statusWaitingWindow)
	}

	// Error statuses must NOT re-enter synchronization on an unchanged
	// config — a failure sticks until the config is saved again on the app.
	for _, status := range []string{"", statusSynced, statusErrorUpdateCmd, statusErrorGetCert, statusErrorWriteCert, statusErrorGeneral} {
		if isPendingWorkStatus(status) {
			t.Fatalf("isPendingWorkStatus(%q) = true, want false", status)
		}
	}
}

func TestSynchronizeCertificates_DoesNotRetryFailureDuringNormalPoll(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:            "a",
				CertificateId: "cert-a",
				LastStatus:    statusErrorUpdateCmd,
			},
		},
	}

	statuses := SynchronizeCertificates(nil, false)

	if len(statuses) != 0 {
		t.Fatalf("len(statuses) = %d, want 0 (failed config must not retry without a change)", len(statuses))
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusErrorUpdateCmd {
		t.Fatalf("LastStatus = %q, want %q preserved", got, statusErrorUpdateCmd)
	}
}

func TestSynchronizeCertificates_ReportsRepeatedErrorStatusOnRetry(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				// Missing destination paths fail with ERROR_GENERAL, the same
				// status the config is already in — the retry (triggered by a
				// config change) must still be reported so the backend sees
				// the fresh message.
				Id:            "a",
				CertificateId: "cert-a",
				LastStatus:    statusErrorGeneral,
			},
		},
	}

	statuses := SynchronizeCertificates(map[string]ConfigChange{"a": {Changed: true}}, false)

	if len(statuses) != 1 {
		t.Fatalf("len(statuses) = %d, want 1", len(statuses))
	}
	if statuses[0].Status != statusErrorGeneral {
		t.Fatalf("Status = %q, want %q", statuses[0].Status, statusErrorGeneral)
	}
}

// writeSelfSignedCertPEM writes a freshly generated self-signed certificate to
// path and returns its SHA1 fingerprint in hex.
func writeSelfSignedCertPEM(t *testing.T, path string) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "certkit-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	sum := sha1.Sum(der)
	return hex.EncodeToString(sum[:])
}

func TestSynchronizeCertificates_ForceSyncPreservesFailureWhenNothingToDo(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The on-disk certificate matches the expected SHA1, so a force sync (as
	// happens on every agent restart) has nothing to do. The standing update
	// command failure must persist — no erroneous SYNCED may be pushed.
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        certPath,
				AllInOne:              true,
				LatestCertificateSha1: certSha1,
				UpdateCmd:             "echo hi",
				LastStatus:            statusErrorUpdateCmd,
			},
		},
	}

	statuses := SynchronizeCertificates(nil, true)

	if len(statuses) != 0 {
		t.Fatalf("len(statuses) = %d, want 0 (got %+v)", len(statuses), statuses)
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusErrorUpdateCmd {
		t.Fatalf("LastStatus = %q, want %q preserved", got, statusErrorUpdateCmd)
	}
}

func TestSynchronizeCertificates_ForceSyncStaysQuietWhenSyncedAndUnchanged(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The on-disk certificate matches and the local status is already SYNCED.
	// A force sync runs the synchronization checks but reports nothing when
	// the outcome matches the last reported status.
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        certPath,
				AllInOne:              true,
				LatestCertificateSha1: certSha1,
				LastStatus:            statusSynced,
			},
		},
	}

	statuses := SynchronizeCertificates(nil, true)

	if len(statuses) != 0 {
		t.Fatalf("len(statuses) = %d, want 0 (unchanged SYNCED config must not re-report on force sync, got %+v)", len(statuses), statuses)
	}
}

func TestSynchronizeCertificates_NormalPollStaysQuietWhenSyncedAndUnchanged(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        certPath,
				AllInOne:              true,
				LatestCertificateSha1: certSha1,
				LastStatus:            statusSynced,
			},
		},
	}

	statuses := SynchronizeCertificates(nil, false)

	if len(statuses) != 0 {
		t.Fatalf("len(statuses) = %d, want 0 (unchanged SYNCED config must not chatter on normal polls, got %+v)", len(statuses), statuses)
	}
}

// windowExcludingToday returns a deploy window whose only day is tomorrow, so
// the current time always falls outside it.
func windowExcludingToday() string {
	tomorrow := time.Now().Add(24 * time.Hour).Weekday().String()[:3]
	return "days=" + tomorrow + "|time=00:00-23:59"
}

func TestSynchronizeCertificates_ForceSyncOutsideWindowStaysQuietWhenNothingToDo(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// An agent restart (nightly reboot) force syncs outside the deploy window
	// with the deployed certificate up to date. The config must not be parked
	// as WAITING_FOR_WINDOW, which would run the update command for nothing
	// when the window opens. LastStatus is empty because the startup poll
	// replaced the config list, which only carries over unresolved statuses.
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        certPath,
				AllInOne:              true,
				LatestCertificateSha1: certSha1,
				UpdateWindow:          windowExcludingToday(),
				UpdateCmd:             "echo hi",
			},
		},
	}

	statuses := SynchronizeCertificates(nil, true)

	if len(statuses) != 1 || statuses[0].Status != statusSynced {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusSynced)
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusSynced {
		t.Fatalf("LastStatus = %q, want %q", got, statusSynced)
	}
}

func TestSynchronizeCertificates_ForceSyncOutsideWindowWaitsWhenCertificateMissing(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// Same restart, but the certificate was never written: there is real work,
	// so the config waits for the window instead of fetching now.
	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        filepath.Join(t.TempDir(), "missing.pem"),
				AllInOne:              true,
				LatestCertificateSha1: "abc",
				UpdateWindow:          windowExcludingToday(),
			},
		},
	}

	statuses := SynchronizeCertificates(nil, true)

	if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusWaitingWindow)
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusWaitingWindow {
		t.Fatalf("LastStatus = %q, want %q", got, statusWaitingWindow)
	}
}

func TestSynchronizeCertificates_ChangedConfigOutsideWindowWaits(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// A changed config always has work (its update command re-runs), so it
	// waits for the window even though the deployed certificate is current.
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        certPath,
				AllInOne:              true,
				LatestCertificateSha1: certSha1,
				UpdateWindow:          windowExcludingToday(),
				UpdateCmd:             "echo hi",
				LastStatus:            statusSynced,
			},
		},
	}

	statuses := SynchronizeCertificates(map[string]ConfigChange{"a": {Changed: true}}, false)

	if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusWaitingWindow)
	}
}

func TestSynchronizeCertificates_ChangedConfigAlreadyWaitingReportsWaitingAgain(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The config was already waiting for its window when it was saved again on
	// the server (or its certificate renewed). The server set it back to
	// PENDING_SYNC at that point, so WAITING_FOR_WINDOW must be reported again
	// even though the agent's own status for the config hasn't changed.
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{
				Id:                    "a",
				CertificateId:         "cert-a",
				PemDestination:        certPath,
				AllInOne:              true,
				LatestCertificateSha1: certSha1,
				UpdateWindow:          windowExcludingToday(),
				UpdateCmd:             "echo hi",
				LastStatus:            statusWaitingWindow,
			},
		},
	}

	statuses := SynchronizeCertificates(map[string]ConfigChange{"a": {Changed: true}}, false)

	if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusWaitingWindow)
	}

	// The polls that follow carry no change, so they stay quiet until the
	// window opens.
	statuses = SynchronizeCertificates(nil, false)

	if len(statuses) != 0 {
		t.Fatalf("len(statuses) = %d, want 0 (a waiting config must not re-report on every poll, got %+v)", len(statuses), statuses)
	}
}

// upToDateConfig is a configuration whose certificate on disk is already the
// latest one, so synchronizing it finds nothing to fetch.
func upToDateConfig(t *testing.T) config.CertificateConfiguration {
	t.Helper()

	certPath := filepath.Join(t.TempDir(), "cert.pem")
	certSha1 := writeSelfSignedCertPEM(t, certPath)

	return config.CertificateConfiguration{
		Id:                    "a",
		CertificateId:         "cert-a",
		PemDestination:        certPath,
		AllInOne:              true,
		LatestCertificateSha1: certSha1,
		UpdateCmd:             "echo hi",
	}
}

// interruptedDeployConfig is a configuration as an agent finds it on the run
// after it was stopped in the middle of a deployment: the new certificate is
// already on disk, and config.json still carries the change as pending and the
// mark the deployment made when it started.
func interruptedDeployConfig(t *testing.T) config.CertificateConfiguration {
	t.Helper()

	cfg := upToDateConfig(t)
	cfg.DeployPending = true
	cfg.DeployStartedAt = timePtr(baseTime)
	return cfg
}

func assertInterruptedDeployReported(t *testing.T, statuses []api.AgentConfigStatusUpdate) {
	t.Helper()

	if len(statuses) != 1 || statuses[0].Status != statusErrorUpdateCmd {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusErrorUpdateCmd)
	}
	for _, want := range []string{"stopped unexpectedly", "antivirus", "started 2025-01-01 00:00 UTC", "does not retry"} {
		if !strings.Contains(statuses[0].Message, want) {
			t.Fatalf("Message = %q, want it to mention %q", statuses[0].Message, want)
		}
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusErrorUpdateCmd {
		t.Fatalf("LastStatus = %q, want %q", got, statusErrorUpdateCmd)
	}
}

func TestSynchronizeCertificates_ReportsInterruptedDeployAsFailed(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The force sync of an agent start finds the certificate on disk up to
	// date. Without the mark it reported SYNCED here, though the update command
	// never finished.
	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{interruptedDeployConfig(t)},
	}

	assertInterruptedDeployReported(t, SynchronizeCertificates(nil, true))

	// The mark stays until the report has reached the server, so a report that
	// could not be sent goes out again, on an ordinary poll too.
	if config.CurrentConfig.CertificateConfigurations[0].DeployStartedAt == nil {
		t.Fatalf("DeployStartedAt was cleared before the failure was reported to the server")
	}
	assertInterruptedDeployReported(t, SynchronizeCertificates(nil, false))
}

func TestSynchronizeCertificates_InterruptedDeployIsNotRetriedOnceReported(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{interruptedDeployConfig(t)},
	}

	assertInterruptedDeployReported(t, SynchronizeCertificates(nil, false))
	clearReportedInterruptedDeploys()

	saved, err := config.ReadConfigFile(config.CurrentPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if saved.CertificateConfigurations[0].DeployStartedAt != nil {
		t.Fatalf("saved DeployStartedAt = %v, want it cleared once the failure is reported", saved.CertificateConfigurations[0].DeployStartedAt)
	}
	if saved.CertificateConfigurations[0].DeployPending {
		t.Fatalf("saved DeployPending = true, want it cleared: the change it stood for is the deployment that failed")
	}
	if got := saved.CertificateConfigurations[0].LastStatus; got != statusErrorUpdateCmd {
		t.Fatalf("saved LastStatus = %q, want %q", got, statusErrorUpdateCmd)
	}

	// From here it is a failure like any other: neither later polls nor a
	// restart deploy again or change the status.
	for _, forceSync := range []bool{false, true} {
		if statuses := SynchronizeCertificates(nil, forceSync); len(statuses) != 0 {
			t.Fatalf("forceSync=%t: statuses = %+v, want none (a reported interruption must not retry or re-report)", forceSync, statuses)
		}
		if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusErrorUpdateCmd {
			t.Fatalf("forceSync=%t: LastStatus = %q, want %q preserved", forceSync, got, statusErrorUpdateCmd)
		}
	}
}

func TestSynchronizeCertificates_InterruptedDeployIsReportedOutsideDeployWindow(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// Reporting the failure deploys nothing, so it does not wait for the
	// window, and the configuration is not parked to run when the window opens.
	cfg := interruptedDeployConfig(t)
	cfg.UpdateWindow = windowExcludingToday()
	cfg.LastStatus = statusWaitingWindow

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{cfg},
	}

	assertInterruptedDeployReported(t, SynchronizeCertificates(nil, true))
}

func TestSynchronizeCertificates_ChangedConfigSupersedesInterruptedDeploy(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The deployment was re-run on the server (or its certificate renewed)
	// before the agent came back. It deploys again as any changed
	// configuration does, here by waiting for its window, and the old
	// interruption is not reported.
	cfg := interruptedDeployConfig(t)
	cfg.UpdateWindow = windowExcludingToday()

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{cfg},
	}

	statuses := SynchronizeCertificates(map[string]ConfigChange{"a": {Changed: true}}, true)

	if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusWaitingWindow)
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].DeployStartedAt; got != nil {
		t.Fatalf("DeployStartedAt = %v, want it cleared", got)
	}
	saved, err := config.ReadConfigFile(config.CurrentPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if saved.CertificateConfigurations[0].DeployStartedAt != nil {
		t.Fatalf("saved DeployStartedAt = %v, want it cleared", saved.CertificateConfigurations[0].DeployStartedAt)
	}
}

func TestSynchronizeCertificates_MarksConfigFileWhileDeploymentRuns(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The update command copies config.json as it is while the deployment
	// runs, which is what an agent started after a kill would find. "cp" works
	// in both bash and Windows PowerShell.
	duringDeployPath := filepath.Join(t.TempDir(), "config-during-deploy.json")
	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")

	cfg := upToDateConfig(t)
	cfg.UpdateCmd = "cp '" + config.CurrentPath + "' '" + duringDeployPath + "'"
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{cfg},
	}

	// As PollForConfiguration leaves a changed configuration.
	changes := map[string]ConfigChange{"a": {Changed: true}}
	markChangesPending(changes)

	statuses := SynchronizeCertificates(changes, false)

	if len(statuses) != 1 || statuses[0].Status != statusSynced {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusSynced)
	}

	duringDeploy, err := config.ReadConfigFile(duringDeployPath)
	if err != nil {
		t.Fatalf("read config copied during the deployment: %v", err)
	}
	if duringDeploy.CertificateConfigurations[0].DeployStartedAt == nil {
		t.Fatalf("config.json had no deploy_started_at while the update command ran")
	}

	// Once the deployment is over nothing is left behind, in memory or on disk.
	if got := config.CurrentConfig.CertificateConfigurations[0]; got.DeployStartedAt != nil || got.DeployPending {
		t.Fatalf("after the deployment: DeployStartedAt = %v, DeployPending = %t, want both cleared", got.DeployStartedAt, got.DeployPending)
	}
	saved, err := config.ReadConfigFile(config.CurrentPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if got := saved.CertificateConfigurations[0]; got.DeployStartedAt != nil || got.DeployPending {
		t.Fatalf("saved after the deployment: DeployStartedAt = %v, DeployPending = %t, want both cleared", got.DeployStartedAt, got.DeployPending)
	}
	if got := saved.CertificateConfigurations[0].LastStatus; got != statusSynced {
		t.Fatalf("saved LastStatus = %q, want %q", got, statusSynced)
	}
}

func TestSynchronizeCertificates_PendingChangeFromBeforeAStopIsStillDeployed(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The agent accepted a change (a re-run, or a renewal whose certificate
	// another deployment sharing the same files has already written) and was
	// stopped before it got to it. The next run sees no change from the server
	// and an up-to-date certificate, and used to report SYNCED. It has to treat
	// the configuration as changed instead, which outside the deploy window
	// means waiting for the window. An ordinary poll does the same, for an
	// agent whose first poll after starting failed.
	for _, forceSync := range []bool{true, false} {
		cfg := upToDateConfig(t)
		cfg.UpdateWindow = windowExcludingToday()
		cfg.DeployPending = true

		config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
		config.CurrentConfig = config.Config{
			CertificateConfigurations: []config.CertificateConfiguration{cfg},
		}

		statuses := SynchronizeCertificates(nil, forceSync)

		if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
			t.Fatalf("forceSync=%t: statuses = %+v, want a single %s", forceSync, statuses, statusWaitingWindow)
		}
		saved, err := config.ReadConfigFile(config.CurrentPath)
		if err != nil {
			t.Fatalf("read saved config: %v", err)
		}
		if saved.CertificateConfigurations[0].DeployPending {
			t.Fatalf("forceSync=%t: saved DeployPending = true, want it cleared now that the configuration is waiting for its window", forceSync)
		}
	}
}

func TestSynchronizeCertificates_NothingToDeployLeavesNoMark(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// An agent start with everything up to date deploys nothing, so it must not
	// mark anything: a second stop right then is not an interrupted deployment.
	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{upToDateConfig(t)},
	}

	statuses := SynchronizeCertificates(nil, true)

	if len(statuses) != 1 || statuses[0].Status != statusSynced {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusSynced)
	}
	saved, err := config.ReadConfigFile(config.CurrentPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if saved.CertificateConfigurations[0].DeployStartedAt != nil {
		t.Fatalf("saved DeployStartedAt = %v, want none", saved.CertificateConfigurations[0].DeployStartedAt)
	}
}

func TestMarkDeployStarted_SavesMarkForThatConfigOnly(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{Id: "a"},
			{Id: "b"},
		},
	}

	markDeployStarted("b")

	saved, err := config.ReadConfigFile(config.CurrentPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if saved.CertificateConfigurations[0].DeployStartedAt != nil {
		t.Fatalf("config a: saved DeployStartedAt = %v, want none", saved.CertificateConfigurations[0].DeployStartedAt)
	}
	if saved.CertificateConfigurations[1].DeployStartedAt == nil {
		t.Fatalf("config b: no saved DeployStartedAt, want the deployment start")
	}
}

func TestMarkChangesPending_FlagsOnlyChangedConfigs(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{Id: "changed"},
			{Id: "format-only"},
			{Id: "unchanged"},
			{Id: "pending-already", DeployPending: true},
		},
	}

	markChangesPending(map[string]ConfigChange{
		"changed":     {Changed: true},
		"format-only": {FormatChanged: true},
	})

	want := map[string]bool{"changed": true, "format-only": false, "unchanged": false, "pending-already": true}
	for _, cfg := range config.CurrentConfig.CertificateConfigurations {
		if cfg.DeployPending != want[cfg.Id] {
			t.Fatalf("config %s: DeployPending = %t, want %t", cfg.Id, cfg.DeployPending, want[cfg.Id])
		}
	}
}

func TestPreserveUnresolvedStatuses_PreservesUnfinishedWork(t *testing.T) {
	// The poll response replaces the configuration list and knows nothing of
	// a pending change or a deployment's mark, on a restart as on any poll.
	incoming := []config.CertificateConfiguration{
		{Id: "a"},
		{Id: "b"},
		{Id: "c"},
	}

	preserveUnresolvedStatuses(
		[]config.CertificateConfiguration{
			{Id: "a", DeployPending: true, DeployStartedAt: timePtr(baseTime)},
			{Id: "b", DeployPending: true},
			{Id: "c"},
		},
		incoming,
	)

	if !incoming[0].DeployPending || incoming[0].DeployStartedAt == nil || !incoming[0].DeployStartedAt.Equal(baseTime) {
		t.Fatalf("config a: DeployPending = %t, DeployStartedAt = %v, want both preserved", incoming[0].DeployPending, incoming[0].DeployStartedAt)
	}
	if !incoming[1].DeployPending || incoming[1].DeployStartedAt != nil {
		t.Fatalf("config b: DeployPending = %t, DeployStartedAt = %v, want pending only", incoming[1].DeployPending, incoming[1].DeployStartedAt)
	}
	if incoming[2].DeployPending || incoming[2].DeployStartedAt != nil {
		t.Fatalf("config c: DeployPending = %t, DeployStartedAt = %v, want neither", incoming[2].DeployPending, incoming[2].DeployStartedAt)
	}
}

func TestApplyLockedConfigUpdates_KeepsUnfinishedWork(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	// A locked agent keeps its own configuration list, unfinished work
	// included, whether or not the certificate renewed in the meantime.
	for _, incomingSha1 := range []string{"abc", "def"} {
		config.CurrentConfig = config.Config{
			CertificateConfigurations: []config.CertificateConfiguration{
				{Id: "a", LatestCertificateSha1: "abc", DeployPending: true, DeployStartedAt: timePtr(baseTime)},
			},
		}

		applyLockedConfigUpdates([]config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: incomingSha1},
		})

		if got := config.CurrentConfig.CertificateConfigurations[0]; !got.DeployPending || got.DeployStartedAt == nil {
			t.Fatalf("incoming sha1 %q: DeployPending = %t, DeployStartedAt = %v, want both kept", incomingSha1, got.DeployPending, got.DeployStartedAt)
		}
	}
}

func TestDeployMayBeRunning(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	tests := []struct {
		name      string
		startedAt *time.Time
		want      bool
	}{
		{"no deployment marked", nil, false},
		{"started a minute ago", timePtr(time.Now().Add(-time.Minute)), true},
		{"started just inside the time a deployment can take", timePtr(time.Now().Add(-maxDeployTime + time.Minute)), true},
		{"started longer ago than a deployment can take", timePtr(time.Now().Add(-maxDeployTime - time.Minute)), false},
		{"start time in the future after a clock change", timePtr(time.Now().Add(time.Hour)), false},
	}

	for _, tt := range tests {
		config.CurrentConfig = config.Config{
			CertificateConfigurations: []config.CertificateConfiguration{
				{Id: "a"},
				{Id: "b", DeployStartedAt: tt.startedAt},
			},
		}
		if got := DeployMayBeRunning(); got != tt.want {
			t.Fatalf("%s: DeployMayBeRunning() = %t, want %t", tt.name, got, tt.want)
		}
	}
}

func TestIsErrorStatus(t *testing.T) {
	for _, status := range []string{statusErrorUpdateCmd, statusErrorGetCert, statusErrorWriteCert, statusErrorGeneral} {
		if !isErrorStatus(status) {
			t.Fatalf("isErrorStatus(%q) = false, want true", status)
		}
	}

	for _, status := range []string{"", statusSynced, statusWaitingWindow} {
		if isErrorStatus(status) {
			t.Fatalf("isErrorStatus(%q) = true, want false", status)
		}
	}
}

func TestUpdateVariableStoreRoundTripAndReplace(t *testing.T) {
	t.Cleanup(func() { setUpdateVariables(nil) })

	setUpdateVariables(map[string][]utils.UpdateVariable{
		"cfg-a": {{Name: "DB_PASSWORD", Value: "hunter2"}},
		"cfg-b": {{Name: "API_TOKEN", Value: "tok"}},
	})

	if got := getUpdateVariables("cfg-a"); len(got) != 1 || got[0].Value != "hunter2" {
		t.Fatalf("cfg-a roundtrip failed: %+v", got)
	}
	if got := getUpdateVariables("missing"); got != nil {
		t.Fatalf("missing key should return nil, got %+v", got)
	}

	// Replace wholesale — cfg-a must disappear because the new map omits it.
	setUpdateVariables(map[string][]utils.UpdateVariable{
		"cfg-b": {{Name: "API_TOKEN", Value: "rotated"}},
	})
	if got := getUpdateVariables("cfg-a"); got != nil {
		t.Fatalf("cfg-a should be gone after replace, got %+v", got)
	}
	if got := getUpdateVariables("cfg-b"); len(got) != 1 || got[0].Value != "rotated" {
		t.Fatalf("cfg-b should reflect rotated value, got %+v", got)
	}

	// nil clears — required so a poll response with no vars wipes the store.
	setUpdateVariables(nil)
	if got := getUpdateVariables("cfg-b"); got != nil {
		t.Fatalf("nil setter should clear, got %+v", got)
	}
}

func TestDetectChangedConfigs_RunRequestTriggersChange(t *testing.T) {
	for _, ignoreWindow := range []bool{false, true} {
		result := detectChangedConfigs(
			[]config.CertificateConfiguration{
				{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", PemDestination: "/a.pem"},
			},
			[]config.CertificateConfiguration{
				{Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", PemDestination: "/a.pem", RunRequestedDate: timePtr(newTime), RunIgnoreWindow: ignoreWindow},
			},
		)

		assertConfigChange(t, result, "a", true, false, nil)
		if got := result["a"].IgnoreWindow; got != ignoreWindow {
			t.Fatalf("IgnoreWindow = %t, want %t", got, ignoreWindow)
		}
	}
}

func TestDetectChangedConfigs_RunRequestIsActedOnOnce(t *testing.T) {
	accepted := config.CertificateConfiguration{
		Id: "a", LastConfigurationUpdateDate: timePtr(baseTime), LatestCertificateSha1: "abc", PemDestination: "/a.pem",
		RunRequestedDate: timePtr(newTime), RunIgnoreWindow: true,
	}

	// The server keeps the request on the configuration, so every full poll
	// response carries it again.
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{accepted},
		[]config.CertificateConfiguration{accepted},
	)
	assertConfigChange(t, result, "a", false, false, nil)
	if result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = true for a request that was already accepted")
	}

	// A renewal after it is an ordinary change. It must wait for the window
	// even though the request it arrives with was one that ignored it.
	renewed := accepted
	renewed.LatestCertificateSha1 = "def"
	result = detectChangedConfigs(
		[]config.CertificateConfiguration{accepted},
		[]config.CertificateConfiguration{renewed},
	)
	assertConfigChange(t, result, "a", true, false, nil)
	if result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = true for a renewal, want it only for the run request itself")
	}
}

func TestDetectChangedConfigs_RunRequestRemovedIsNotAChange(t *testing.T) {
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "abc", PemDestination: "/a.pem", RunRequestedDate: timePtr(newTime), RunIgnoreWindow: true},
		},
		[]config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "abc", PemDestination: "/a.pem"},
		},
	)

	assertConfigChange(t, result, "a", false, false, nil)
	if result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = true with no run request")
	}
}

func TestDetectChangedConfigs_NewConfigNeverIgnoresTheWindow(t *testing.T) {
	// A configuration the agent has not seen before deploys as any new one
	// does. A request already on it was not made for this deployment.
	result := detectChangedConfigs(
		[]config.CertificateConfiguration{},
		[]config.CertificateConfiguration{
			{Id: "a", PemDestination: "/a.pem", RunRequestedDate: timePtr(newTime), RunIgnoreWindow: true},
		},
	)

	assertConfigChange(t, result, "a", true, false, nil)
	if result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = true for a new configuration")
	}
}

func TestApplyLockedConfigUpdates_RunRequestRunsTheLockedConfiguration(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	locked := config.CertificateConfiguration{
		Id:                          "a",
		LastConfigurationUpdateDate: timePtr(baseTime),
		LatestCertificateSha1:       "abc",
		PemDestination:              "/locked.pem",
		UpdateWindow:                "days=Sat|time=01:00-02:00",
		UpdateCmd:                   "locked command",
		LastStatus:                  statusSynced,
	}
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{locked},
	}

	// Everything else about the server's copy differs, as it would after the
	// configuration was edited in the app while the agent was locked.
	fromServer := config.CertificateConfiguration{
		Id:                          "a",
		LastConfigurationUpdateDate: timePtr(newTime),
		LatestCertificateSha1:       "abc",
		PemDestination:              "/changed.pem",
		UpdateWindow:                "",
		UpdateCmd:                   "changed command",
		RunRequestedDate:            timePtr(newTime),
	}

	result := applyLockedConfigUpdates([]config.CertificateConfiguration{fromServer})

	assertConfigChange(t, result, "a", true, false, nil)
	if result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = true, want false for a request that did not ask for it")
	}

	got := config.CurrentConfig.CertificateConfigurations[0]
	if got.RunRequestedDate == nil || !got.RunRequestedDate.Equal(newTime) {
		t.Fatalf("RunRequestedDate = %v, want %v kept so the request is not acted on again", got.RunRequestedDate, newTime)
	}
	if got.LastStatus != "" {
		t.Fatalf("LastStatus = %q, want empty (SYNCED must reset so the result of the run is reported)", got.LastStatus)
	}
	if got.PemDestination != locked.PemDestination || got.UpdateWindow != locked.UpdateWindow || got.UpdateCmd != locked.UpdateCmd {
		t.Fatalf("locked configuration changed: %+v", got)
	}
	if !got.LastConfigurationUpdateDate.Equal(baseTime) {
		t.Fatalf("LastConfigurationUpdateDate = %v, want %v left alone", got.LastConfigurationUpdateDate, baseTime)
	}

	// The same response again, as the server sends until it sees the date
	// come back, changes nothing.
	config.CurrentConfig.CertificateConfigurations[0].LastStatus = statusSynced
	result = applyLockedConfigUpdates([]config.CertificateConfiguration{fromServer})
	if len(result) != 0 {
		t.Fatalf("len(result) = %d on a repeated run request, want 0", len(result))
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusSynced {
		t.Fatalf("LastStatus = %q after a repeated run request, want %q", got, statusSynced)
	}
}

func TestApplyLockedConfigUpdates_RunRequestCanIgnoreTheWindowOnce(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "abc", LastStatus: statusWaitingWindow},
		},
	}

	result := applyLockedConfigUpdates([]config.CertificateConfiguration{
		{Id: "a", LatestCertificateSha1: "abc", RunRequestedDate: timePtr(newTime), RunIgnoreWindow: true},
	})

	assertConfigChange(t, result, "a", true, false, nil)
	if !result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = false, want true")
	}
	if got := config.CurrentConfig.CertificateConfigurations[0].LastStatus; got != statusWaitingWindow {
		t.Fatalf("LastStatus = %q, want %q preserved", got, statusWaitingWindow)
	}

	// The certificate renews later. The response still carries the old
	// request, and the renewal must not inherit its permission.
	result = applyLockedConfigUpdates([]config.CertificateConfiguration{
		{Id: "a", LatestCertificateSha1: "def", RunRequestedDate: timePtr(newTime), RunIgnoreWindow: true},
	})

	assertConfigChange(t, result, "a", true, false, nil)
	if result["a"].IgnoreWindow {
		t.Fatalf("IgnoreWindow = true for a renewal, want it only for the run request itself")
	}
}

func TestApplyLockedConfigUpdates_RunRequestRemovedIsNotAChange(t *testing.T) {
	previousConfig := config.CurrentConfig
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
	})

	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{
			{Id: "a", LatestCertificateSha1: "abc", LastStatus: statusSynced, RunRequestedDate: timePtr(newTime), RunIgnoreWindow: true},
		},
	}

	result := applyLockedConfigUpdates([]config.CertificateConfiguration{
		{Id: "a", LatestCertificateSha1: "abc"},
	})

	if len(result) != 0 {
		t.Fatalf("len(result) = %d, want 0", len(result))
	}
	// The agent sends back what the server has, or the server would see a
	// difference on every poll.
	if got := config.CurrentConfig.CertificateConfigurations[0]; got.RunRequestedDate != nil || got.RunIgnoreWindow {
		t.Fatalf("RunRequestedDate = %v, RunIgnoreWindow = %t, want both cleared to match the server", got.RunRequestedDate, got.RunIgnoreWindow)
	}
}

func TestSynchronizeCertificates_RunRequestIgnoringWindowDeploysOutsideIt(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// Whether the config was synced, failing, or already waiting for its
	// window, a requested run that ignores the window deploys right away.
	for _, lastStatus := range []string{"", statusErrorUpdateCmd, statusWaitingWindow} {
		ranPath := filepath.Join(t.TempDir(), "ran.json")
		config.CurrentPath = filepath.Join(t.TempDir(), "config.json")

		cfg := upToDateConfig(t)
		cfg.UpdateWindow = windowExcludingToday()
		cfg.LastStatus = lastStatus
		// "cp" works in both bash and Windows PowerShell.
		cfg.UpdateCmd = "cp '" + config.CurrentPath + "' '" + ranPath + "'"
		config.CurrentConfig = config.Config{
			CertificateConfigurations: []config.CertificateConfiguration{cfg},
		}

		changes := map[string]ConfigChange{"a": {Changed: true, IgnoreWindow: true}}
		markChangesPending(changes)

		statuses := SynchronizeCertificates(changes, false)

		if len(statuses) != 1 || statuses[0].Status != statusSynced {
			t.Fatalf("last status %q: statuses = %+v, want a single %s", lastStatus, statuses, statusSynced)
		}
		if _, err := os.Stat(ranPath); err != nil {
			t.Fatalf("last status %q: the update command did not run: %v", lastStatus, err)
		}
		if got := config.CurrentConfig.CertificateConfigurations[0].UpdateWindow; got != cfg.UpdateWindow {
			t.Fatalf("last status %q: UpdateWindow = %q, want %q left as it was", lastStatus, got, cfg.UpdateWindow)
		}

		// The permission was for that run only. The next change waits.
		statuses = SynchronizeCertificates(map[string]ConfigChange{"a": {Changed: true}}, false)
		if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
			t.Fatalf("last status %q: statuses after the run = %+v, want a single %s", lastStatus, statuses, statusWaitingWindow)
		}
	}
}

func TestSynchronizeCertificates_RunRequestWithoutIgnoreWaitsForWindow(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	ranPath := filepath.Join(t.TempDir(), "ran.json")
	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")

	cfg := upToDateConfig(t)
	cfg.UpdateWindow = windowExcludingToday()
	cfg.UpdateCmd = "cp '" + config.CurrentPath + "' '" + ranPath + "'"
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{cfg},
	}

	statuses := SynchronizeCertificates(map[string]ConfigChange{"a": {Changed: true}}, false)

	if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusWaitingWindow)
	}
	if _, err := os.Stat(ranPath); err == nil {
		t.Fatalf("the update command ran outside the deploy window")
	}
}

func TestSynchronizeCertificates_InterruptedRunDoesNotKeepIgnoringTheWindow(t *testing.T) {
	previousConfig := config.CurrentConfig
	previousPath := config.CurrentPath
	t.Cleanup(func() {
		config.CurrentConfig = previousConfig
		config.CurrentPath = previousPath
	})

	// The agent accepted a run that ignores the window and stopped before it
	// got to it. What is left in config.json is a pending change and the
	// request it came from. The next start deploys the pending change, but
	// within the window: the permission to ignore it is not kept.
	cfg := upToDateConfig(t)
	cfg.UpdateWindow = windowExcludingToday()
	cfg.DeployPending = true
	cfg.RunRequestedDate = timePtr(newTime)
	cfg.RunIgnoreWindow = true

	config.CurrentPath = filepath.Join(t.TempDir(), "config.json")
	config.CurrentConfig = config.Config{
		CertificateConfigurations: []config.CertificateConfiguration{cfg},
	}

	statuses := SynchronizeCertificates(nil, true)

	if len(statuses) != 1 || statuses[0].Status != statusWaitingWindow {
		t.Fatalf("statuses = %+v, want a single %s", statuses, statusWaitingWindow)
	}
}
