package agent

import (
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/certkit-io/certkit-agent/api"
	"github.com/certkit-io/certkit-agent/config"
	agentCrypto "github.com/certkit-io/certkit-agent/crypto"
	"github.com/certkit-io/certkit-agent/utils"
)

const (
	statusSynced         = "SYNCED"
	statusWaitingWindow  = "WAITING_FOR_WINDOW"
	statusErrorUpdateCmd = "ERROR_UPDATE_CMD"
	statusErrorGetCert   = "ERROR_GET_CERTS"
	statusErrorWriteCert = "ERROR_WRITE_CERTS"
	statusErrorGeneral   = "ERROR_GENERAL"
)

// updateCommandTimeout is how long an update command may run before the agent
// kills it, along with every process it started. A deploy script stuck on a
// prompt nobody will answer would otherwise block the agent indefinitely.
const updateCommandTimeout = 20 * time.Minute

func SynchronizeCertificates(configChanges map[string]ConfigChange, forceSync bool) []api.AgentConfigStatusUpdate {
	statuses := make([]api.AgentConfigStatusUpdate, 0, len(config.CurrentConfig.CertificateConfigurations))
	configDirty := false

	for i := range config.CurrentConfig.CertificateConfigurations {
		cfg := &config.CurrentConfig.CertificateConfigurations[i]
		change := configChanges[cfg.Id]

		// A deployment was running when the agent last stopped, and nothing has
		// changed since that would deploy again anyway. See markDeployStarted.
		deployInterrupted := cfg.DeployStartedAt != nil && !change.Changed

		// A change the agent accepted on an earlier run, but stopped before
		// getting to, is still due. See markChangesPending. What it changed is
		// no longer known, so the certificate is fetched and written again too.
		if cfg.DeployPending && !change.Changed && !deployInterrupted {
			log.Printf("Config %s has a change the agent stopped before synchronizing", cfg.Id)
			change.Changed = true
			change.FormatChanged = true
		}

		if !change.Changed && !forceSync && !isPendingWorkStatus(cfg.LastStatus) && !deployInterrupted {
			continue
		}
		if change.Changed {
			log.Printf("Config %s changed, synchronizing", cfg.Id)
		}

		var status api.AgentConfigStatusUpdate
		deployFinished := false
		if deployInterrupted {
			status = interruptedDeployStatus(*cfg)
		} else {
			status = synchronizeCertificate(*cfg, change)
			// The mark is set if this synchronization deployed anything. It
			// has returned, so that deployment is over, whatever its result.
			if cfg.DeployStartedAt != nil {
				cfg.DeployStartedAt = nil
				deployFinished = true
				configDirty = true
			}
		}
		// Either way, a pending change has now been dealt with.
		if cfg.DeployPending {
			cfg.DeployPending = false
			configDirty = true
		}
		if status.ConfigId != "" {
			// Error statuses are re-sent every cycle, not just on transition,
			// so a retried failure refreshes the message on the backend.
			// Non-error statuses (e.g. WAITING_FOR_WINDOW on every poll) are
			// only sent when the status changes, with one exception: a config
			// that changes while it is already waiting for its window. The
			// server set it back to PENDING_SYNC when the change was made, and
			// it stays there until the agent reports a status again.
			stillWaitingAfterChange := change.Changed && status.Status == statusWaitingWindow
			if status.Status != "" && (status.Status != cfg.LastStatus || isErrorStatus(status.Status) || stillWaitingAfterChange) {
				statuses = append(statuses, status)
				if status.Status != cfg.LastStatus {
					cfg.LastStatus = status.Status
					configDirty = true
				}
			}
		}
		// Save a finished deployment now rather than after the configurations
		// that follow, so the mark only outlives a deployment the agent stopped
		// in the middle of. A failed save is retried below.
		if deployFinished {
			if err := config.SaveConfig(&config.CurrentConfig, config.CurrentPath); err == nil {
				configDirty = false
			}
		}
	}
	if configDirty {
		if err := config.SaveConfig(&config.CurrentConfig, config.CurrentPath); err != nil {
			reportAgentError(err, "", "")
		}
	}
	return statuses
}

// isUnresolvedStatus reports whether a locally tracked status must survive
// the poll response replacing the configuration list. Error statuses persist
// so a failure is never forgotten (or masked by a later no-op SYNCED);
// WAITING_FOR_WINDOW persists because the work it describes hasn't happened
// yet.
func isUnresolvedStatus(status string) bool {
	return isErrorStatus(status) || status == statusWaitingWindow
}

// isPendingWorkStatus reports whether a status re-enters synchronization even
// though the configuration hasn't changed. Error statuses are deliberately
// excluded: a failure sticks until the configuration is saved again on the
// server or the certificate rotates, rather than re-running a failing update
// command on every poll cycle.
func isPendingWorkStatus(status string) bool {
	return status == statusWaitingWindow
}

func isErrorStatus(status string) bool {
	switch status {
	case statusErrorUpdateCmd,
		statusErrorGetCert,
		statusErrorWriteCert,
		statusErrorGeneral:
		return true
	default:
		return false
	}
}

// deployInterruptedMessage is what the user sees for a deployment that was
// still running when the agent stopped. %s is when that deployment started.
const deployInterruptedMessage = "The agent stopped unexpectedly during this deployment (started %s), so it may be incomplete. " +
	"This is often caused by antivirus or endpoint security (EDR) software terminating the certkit-agent process. " +
	"A crash or an abrupt shutdown of the host can also cause it. " +
	"The agent does not retry automatically, so re-run the deployment once the cause is resolved."

// markDeployStarted records in config.json that a deployment of this
// configuration is starting. SynchronizeCertificates removes the mark as soon
// as the deployment returns, so a mark found on a later run means the agent
// stopped partway through: it was killed, it crashed, or the host went down.
// Without the mark, that later run would find the new certificate already in
// place and report the deployment as synced, though it never finished.
func markDeployStarted(configId string) {
	for i := range config.CurrentConfig.CertificateConfigurations {
		cfg := &config.CurrentConfig.CertificateConfigurations[i]
		if cfg.Id != configId {
			continue
		}
		startedAt := time.Now().UTC().Truncate(time.Second)
		cfg.DeployStartedAt = &startedAt
		if err := config.SaveConfig(&config.CurrentConfig, config.CurrentPath); err != nil {
			// Deploy anyway: all that is lost is noticing an interruption of
			// this one deployment.
			log.Printf("Warning: could not record the start of the deployment in the config file (config=%s): %v", configId, err)
		}
		return
	}
}

// interruptedDeployStatus is the failure reported for a configuration that
// still carries the mark of a deployment the agent never finished. Nothing is
// retried. Like any other failure, it stands until the deployment is re-run or
// saved again on the server, or the certificate renews.
func interruptedDeployStatus(cfg config.CertificateConfiguration) api.AgentConfigStatusUpdate {
	startedAt := cfg.DeployStartedAt.UTC().Format("2006-01-02 15:04 UTC")
	log.Printf("The agent stopped during the deployment started %s. Reporting it as failed; it will not be retried (config=%s).", startedAt, cfg.Id)
	return api.AgentConfigStatusUpdate{
		ConfigId:       cfg.Id,
		LastStatusDate: time.Now().UTC(),
		Status:         statusErrorUpdateCmd,
		Message:        fmt.Sprintf(deployInterruptedMessage, startedAt),
	}
}

// clearReportedInterruptedDeploys removes the marks SynchronizeCertificates
// left in place: those of the interrupted deployments it just reported. It is
// called once that report has reached the server, so a report that could not be
// sent goes out again on the next poll instead of being lost.
func clearReportedInterruptedDeploys() {
	cleared := false
	for i := range config.CurrentConfig.CertificateConfigurations {
		cfg := &config.CurrentConfig.CertificateConfigurations[i]
		if cfg.DeployStartedAt != nil {
			cfg.DeployStartedAt = nil
			cleared = true
		}
	}
	if !cleared {
		return
	}
	if err := config.SaveConfig(&config.CurrentConfig, config.CurrentPath); err != nil {
		reportAgentError(err, "", "")
	}
}

// maxDeployTime is the longest a deployment can still be running after it
// started: the update command's time limit, plus time to fetch and write the
// certificate and to collect the command's output.
const maxDeployTime = updateCommandTimeout + 5*time.Minute

// DeployMayBeRunning reports whether config.json shows a deployment that
// started recently enough to still be running in another agent process. A
// single run (`run --once`) checks it before doing anything. Cron can start
// the next run while a slow deployment is still going, and that run would
// otherwise take the other's deployment for an interrupted one and fail it.
// The agent service has no such doubt: it is the only process deploying, so a
// mark it finds when it starts is from a deployment that was cut short.
func DeployMayBeRunning() bool {
	for _, cfg := range config.CurrentConfig.CertificateConfigurations {
		if cfg.DeployStartedAt == nil {
			continue
		}
		// A start time in the future means the clock was changed, not that a
		// deployment is running.
		runningFor := time.Since(*cfg.DeployStartedAt)
		if runningFor >= 0 && runningFor < maxDeployTime {
			return true
		}
	}
	return false
}

func synchronizeCertificate(cfg config.CertificateConfiguration, change ConfigChange) api.AgentConfigStatusUpdate {
	status := api.AgentConfigStatusUpdate{
		ConfigId:       cfg.Id,
		LastStatusDate: time.Now().UTC(),
	}

	allowed, err := IsWithinUpdateWindow(time.Now(), cfg.UpdateWindow)
	if err != nil {
		log.Printf("Skipping certificate synchronization for config %s: invalid update_window %q (%v)", cfg.Id, cfg.UpdateWindow, err)
		status.Status = statusErrorGeneral
		status.Message = fmt.Sprintf("Skipped by invalid update_window: %s", cfg.UpdateWindow)
		return status
	}
	// A run requested in CertKit can ask to skip the window. That holds for
	// this synchronization only: the window itself is left as it is.
	ignoringWindow := !allowed && change.IgnoreWindow
	if ignoringWindow {
		log.Printf("Synchronizing config %s outside deploy window %q: the run requested in CertKit ignores the window this one time.", cfg.Id, cfg.UpdateWindow)
		allowed = true
	}

	// Outside the window, a config with known work (it changed, or it is
	// already waiting) waits right away. A force sync, which every agent
	// start performs, brings configs here with no known work; those only
	// wait further down, if the deployed certificate turns out to be missing
	// or out of date. Otherwise a nightly reboot outside the window would
	// queue an update command run in every window with nothing to deploy.
	knownWork := change.Changed || change.FormatChanged || cfg.LastStatus == statusWaitingWindow
	if !allowed && knownWork {
		if change.Changed {
			log.Printf("Waiting on synchronization for config %s: outside deploy window: %q", cfg.Id, cfg.UpdateWindow)
		}
		status.Status = statusWaitingWindow
		status.Message = "Waiting for deploy window to finish synchronization."
		return status
	} else if cfg.LastStatus == statusWaitingWindow && !ignoringWindow {
		log.Printf("Inside deploy window: %q. Beginning synchronization checks.", cfg.UpdateWindow)
	}

	if strings.EqualFold(cfg.ConfigType, "iis") {
		return synchronizeIISCertificate(cfg, change)
	}
	if strings.EqualFold(cfg.ConfigType, "rras") || strings.EqualFold(cfg.ConfigType, "direct-access") {
		return synchronizeRemoteAccessCertificate(cfg, change)
	}
	if strings.EqualFold(cfg.ConfigType, "rdp") {
		return synchronizeRDPCertificate(cfg, change)
	}
	if strings.EqualFold(cfg.ConfigType, "exchange") {
		return synchronizeExchangeCertificate(cfg, change)
	}
	if strings.EqualFold(cfg.ConfigType, "windows-cert-store") {
		return synchronizeWindowsCertStoreCertificate(cfg, change)
	}

	resumeApply := cfg.LastStatus == statusWaitingWindow

	isPfx := cfg.IsPfx
	isJks := cfg.IsJKS()
	requiresKeyDestination := !cfg.AllInOne && !isPfx
	if cfg.PemDestination == "" || (requiresKeyDestination && cfg.KeyDestination == "") {
		log.Printf("Skipping certificate config %s: missing destination path(s)", cfg.Id)
		status.Status = statusErrorGeneral
		status.Message = "Error: missing destination path(s) in configuration"
		return status
	}
	if cfg.Id == "" || cfg.CertificateId == "" {
		log.Printf("Skipping certificate config with missing ids (config_id=%s, certificate_id=%s)", cfg.Id, cfg.CertificateId)
		return api.AgentConfigStatusUpdate{}
	}

	needsFetch, err := needsCertificateFetch(cfg)
	if err != nil {
		status.Status = statusErrorGeneral
		status.Message = fmt.Sprintf("Error checking whether we need to fetch certificate: %v", err)
		return status
	}

	shouldFetch := needsFetch || change.FormatChanged
	needsApply := needsFetch || change.Changed || resumeApply

	// Only a force sync with no known work gets this far outside the window.
	if !allowed && (shouldFetch || needsApply) {
		log.Printf("Waiting on synchronization for config %s: deployed certificate is missing or out of date, outside deploy window: %q", cfg.Id, cfg.UpdateWindow)
		status.Status = statusWaitingWindow
		status.Message = "Waiting for deploy window to finish synchronization."
		return status
	}

	if shouldFetch || needsApply {
		markDeployStarted(cfg.Id)
	}

	if shouldFetch {
		if isJks {
			log.Printf("Fetching new certificate for JKS config %s and certificate %s", cfg.Id, cfg.CertificateId)
			response, err := api.FetchCertificate(cfg.Id, cfg.CertificateId)
			if err != nil {
				status.Status = statusErrorGetCert
				status.Message = fmt.Sprintf("Error fetching certificate: %v", err)
				log.Print(status.Message)
				return status
			}
			if response == nil {
				log.Printf("Received no-content reply from fetch for (config_id=%s, certificate_id=%s)", cfg.Id, cfg.CertificateId)
				status.Status = statusErrorGetCert
				status.Message = "Error: no issued certificate returned"
				return status
			}

			if err := writeJksFile(cfg, response); err != nil {
				status.Status = statusErrorWriteCert
				status.Message = fmt.Sprintf("Error writing JKS file: %v", err)
				return status
			}
		} else if isPfx {
			log.Printf("Fetching new PFX for config %s and certificate %s", cfg.Id, cfg.CertificateId)
			pfxResponse, err := api.FetchPfx(cfg.Id, cfg.CertificateId)
			if err != nil {
				status.Status = statusErrorGetCert
				status.Message = fmt.Sprintf("Error fetching PFX: %v", err)
				log.Print(status.Message)
				return status
			}
			if pfxResponse == nil || len(pfxResponse.PfxBytes) == 0 {
				log.Printf("Received no-content reply from fetch-pfx for (config_id=%s, certificate_id=%s)", cfg.Id, cfg.CertificateId)
				status.Status = statusErrorGetCert
				status.Message = "Error: no issued PFX returned"
				return status
			}

			if err := writePfxFiles(cfg, pfxResponse); err != nil {
				status.Status = statusErrorWriteCert
				status.Message = fmt.Sprintf("Error writing PFX files: %v", err)
				return status
			}
		} else {
			log.Printf("Fetching new certificate for config %s and certificate %s", cfg.Id, cfg.CertificateId)
			response, err := api.FetchCertificate(cfg.Id, cfg.CertificateId)
			if err != nil {
				status.Status = statusErrorGetCert
				status.Message = fmt.Sprintf("Error fetching certificate: %v", err)
				log.Print(status.Message)
				return status
			}
			if response == nil {
				log.Printf("Received no-content reply from fetch for (config_id=%s, certificate_id=%s)", cfg.Id, cfg.CertificateId)
				status.Status = statusErrorGetCert
				status.Message = "Error: no issued certificate returned"
				return status
			}

			if err := writeCertificateFiles(cfg, response); err != nil {
				log.Printf("Error writing certificate files: %v", err)
				status.Status = statusErrorWriteCert
				status.Message = fmt.Sprintf("Error writing certificate files: %v", err)
				return status
			}
		}
		cleanupStaleFiles(change.StaleFiles)
	}

	if needsApply {
		if err := applyCertificatePermissions(cfg); err != nil {
			status.Status = statusErrorWriteCert
			status.Message = fmt.Sprintf("Error applying certificate permissions: %v", err)
			return status
		}
	}

	if needsApply {
		if strings.TrimSpace(cfg.UpdateCmd) == "" {
			log.Print("No update command configured; skipping update command.")
		} else {
			if !needsFetch && change.Changed {
				log.Print("Running update cmd due to configuration change...")
			}
			if resumeApply && !ignoringWindow {
				log.Print("Running update command inside deploy window...")
			}
			if commandOutput, err := runUpdateCommand(cfg, getUpdateVariables(cfg.Id)); err != nil {
				status.Status = statusErrorUpdateCmd
				status.Message = fmt.Sprintf("%v\n%v", err, commandOutput)
				return status
			} else {
				status.Message = fmt.Sprintf("Update command output: \n%s", commandOutput)
			}
		}
	} else {
		// Nothing was done, so a standing failure must not be overwritten
		// with SYNCED — it sticks until the configuration is saved again on
		// the server or the certificate rotates.
		if isErrorStatus(cfg.LastStatus) {
			log.Printf("Config %s unchanged since last failure (%s); leaving status as-is (config=%s).", cfg.Id, cfg.LastStatus, cfg.Id)
			return api.AgentConfigStatusUpdate{}
		}
		log.Printf("Synchronization checks complete.  No action taken, everything up to date (config=%s).", cfg.Id)
	}

	status.Status = statusSynced
	return status
}

func needsCertificateFetch(cfg config.CertificateConfiguration) (bool, error) {
	if cfg.IsJKS() {
		jksExists, err := utils.FileExists(cfg.PemDestination)
		if err != nil {
			log.Printf("Failed to stat JKS file %s: %v (forcing fetch)", cfg.PemDestination, err)
			return true, nil
		}
		if !jksExists {
			return true, nil
		}
		if cfg.LatestCertificateSha1 == "" {
			return true, nil
		}
		jksData, err := os.ReadFile(cfg.PemDestination)
		if err != nil {
			log.Printf("Failed to read JKS file %s: %v (forcing fetch)", cfg.PemDestination, err)
			return true, nil
		}
		actualSha1, err := agentCrypto.GetCertificateSha1FromJks(jksData, cfg.KeyDestination)
		if err != nil {
			log.Printf("Failed to read certificate SHA1 from JKS %s: %v (forcing fetch)", cfg.PemDestination, err)
			return true, nil
		}
		if !strings.EqualFold(actualSha1, cfg.LatestCertificateSha1) {
			return true, nil
		}
		return false, nil
	}

	if cfg.IsPfx {
		pfxExists, err := utils.FileExists(cfg.PemDestination)
		if err != nil {
			log.Printf("Failed to stat PFX file %s: %v (forcing fetch)", cfg.PemDestination, err)
			return true, nil
		}
		if !pfxExists {
			return true, nil
		}

		passwordFilePath := pfxPasswordFilePath(cfg.PemDestination)
		passwordExists, err := utils.FileExists(passwordFilePath)
		if err != nil {
			log.Printf("Failed to stat PFX password file %s: %v (forcing fetch)", passwordFilePath, err)
			return true, nil
		}
		if !passwordExists {
			return true, nil
		}

		if cfg.LatestCertificateSha1 == "" {
			return true, nil
		}

		passwordBytes, err := os.ReadFile(passwordFilePath)
		if err != nil {
			log.Printf("Failed to read PFX password file %s: %v (forcing fetch)", passwordFilePath, err)
			return true, nil
		}

		match, err := utils.DoesPfxContainSha1(cfg.PemDestination, string(passwordBytes), cfg.LatestCertificateSha1)
		if err != nil {
			log.Printf("Failed to read certificates from PFX %s: %v (forcing fetch)", cfg.PemDestination, err)
			return true, nil
		}
		if !match {
			log.Printf("PFX does not contain expected SHA1 %s (forcing fetch)", cfg.LatestCertificateSha1)
			return true, nil
		}

		return false, nil
	}

	certExists, err := utils.FileExists(cfg.PemDestination)
	if err != nil {
		return false, err
	}

	if cfg.AllInOne {
		if !certExists {
			return true, nil
		}
	} else {
		keyExists, err := utils.FileExists(cfg.KeyDestination)
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(cfg.ChainDestination) != "" {
			chainExists, err := utils.FileExists(cfg.ChainDestination)
			if err != nil {
				return false, err
			}
			if !chainExists {
				return true, nil
			}
		}
		if !certExists || !keyExists {
			return true, nil
		}
	}

	if !certExists {
		return true, nil
	}

	if cfg.LatestCertificateSha1 == "" {
		return true, nil
	}

	actualSha1, err := utils.GetCertificateSha1(cfg.PemDestination)
	if err != nil {
		return true, err
	}

	if !strings.EqualFold(actualSha1, cfg.LatestCertificateSha1) {
		return true, nil
	}

	return false, nil
}

func writeCertificateFiles(cfg config.CertificateConfiguration, response *api.FetchCertificateResponse) error {
	if response.CertificatePem == "" || response.KeyPem == "" {
		return fmt.Errorf("missing certificate or key payload")
	}

	if err := os.MkdirAll(filepath.Dir(cfg.PemDestination), 0o755); err != nil {
		return err
	}

	if cfg.AllInOne {
		merged := utils.MergeKeyAndCert(response.KeyPem, response.CertificatePem)
		log.Printf("Writing combined PEM to %s", cfg.PemDestination)
		if err := utils.WriteFileAtomic(cfg.PemDestination, []byte(merged), 0o600); err != nil {
			return err
		}
		return nil
	}

	chainDestination := strings.TrimSpace(cfg.ChainDestination)
	certPem := response.CertificatePem
	chainPem := ""
	if chainDestination != "" {
		leafPem, parsedChainPem, err := splitLeafAndChain(response.CertificatePem)
		if err != nil {
			return fmt.Errorf("split certificate pem: %w", err)
		}
		certPem = leafPem
		chainPem = parsedChainPem

		if err := os.MkdirAll(filepath.Dir(chainDestination), 0o755); err != nil {
			return err
		}
	}

	if err := os.MkdirAll(filepath.Dir(cfg.KeyDestination), 0o755); err != nil {
		return err
	}

	log.Printf("Writing PEM to %s", cfg.PemDestination)
	if err := utils.WriteFileAtomic(cfg.PemDestination, []byte(certPem), 0o600); err != nil {
		return err
	}

	if chainDestination != "" {
		log.Printf("Writing chain PEM to %s", chainDestination)
		if err := utils.WriteFileAtomic(chainDestination, []byte(chainPem), 0o600); err != nil {
			return err
		}
	}

	log.Printf("Writing Private Key to %s", cfg.KeyDestination)
	if err := utils.WriteFileAtomic(cfg.KeyDestination, []byte(response.KeyPem), 0o600); err != nil {
		return err
	}

	return nil
}

func cleanupStaleFiles(paths []string) {
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if err := os.Remove(p); err != nil {
			if !os.IsNotExist(err) {
				log.Printf("Warning: failed to remove stale file %s: %v", p, err)
			}
		} else {
			log.Printf("Removed stale file from previous config: %s", p)
		}
	}
}

func writePfxFiles(cfg config.CertificateConfiguration, response *api.FetchPfxResponse) error {
	if len(response.PfxBytes) == 0 {
		return fmt.Errorf("missing PFX payload")
	}

	if err := os.MkdirAll(filepath.Dir(cfg.PemDestination), 0o755); err != nil {
		return err
	}

	log.Printf("Writing PFX to %s", cfg.PemDestination)
	if err := utils.WriteFileAtomic(cfg.PemDestination, response.PfxBytes, 0o600); err != nil {
		return err
	}

	passwordFilePath := pfxPasswordFilePath(cfg.PemDestination)
	log.Printf("Writing PFX password to %s", passwordFilePath)
	if err := utils.WriteFileAtomic(passwordFilePath, []byte(response.Password), 0o600); err != nil {
		return err
	}

	return nil
}

func writeJksFile(cfg config.CertificateConfiguration, response *api.FetchCertificateResponse) error {
	if response.CertificatePem == "" || response.KeyPem == "" {
		return fmt.Errorf("missing certificate or key payload")
	}

	jksBytes, err := agentCrypto.CreateJKS(response.CertificatePem, response.KeyPem, cfg.KeyDestination, cfg.ChainDestination)
	if err != nil {
		return fmt.Errorf("create JKS: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(cfg.PemDestination), 0o755); err != nil {
		return err
	}

	log.Printf("Writing JKS to %s", cfg.PemDestination)
	return utils.WriteFileAtomic(cfg.PemDestination, jksBytes, 0o600)
}

func splitLeafAndChain(certPem string) (string, string, error) {
	data := []byte(certPem)
	var leaf []byte
	var chain []byte
	foundLeaf := false

	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		encoded := pem.EncodeToMemory(block)
		if !foundLeaf {
			leaf = append(leaf, encoded...)
			foundLeaf = true
			continue
		}
		chain = append(chain, encoded...)
	}

	if !foundLeaf {
		return "", "", fmt.Errorf("no certificate block found in PEM")
	}

	return string(leaf), string(chain), nil
}

func applyCertificatePermissions(cfg config.CertificateConfiguration) error {
	if runtime.GOOS != "linux" {
		return nil
	}

	ownerUser := strings.TrimSpace(cfg.OwnerUser)
	ownerGroup := strings.TrimSpace(cfg.OwnerGroup)
	permValue := strings.TrimSpace(cfg.FilePermissions)
	if ownerUser == "" && ownerGroup == "" && permValue == "" {
		return nil
	}

	isJks := cfg.IsJKS()
	paths := []string{cfg.PemDestination}
	if cfg.IsPfx {
		paths = append(paths, pfxPasswordFilePath(cfg.PemDestination))
	} else if !cfg.AllInOne && !isJks {
		paths = append(paths, cfg.KeyDestination)
	}
	chainDestination := strings.TrimSpace(cfg.ChainDestination)
	if chainDestination != "" {
		paths = append(paths, chainDestination)
	}

	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		exists, err := utils.FileExists(path)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if err := applyFileOwnershipAndPermissions(cfg, path); err != nil {
			return err
		}
	}

	return nil
}

func pfxPasswordFilePath(pfxPath string) string {
	fileName := filepath.Base(pfxPath)
	fileExt := filepath.Ext(fileName)
	fileStem := strings.TrimSuffix(fileName, fileExt)
	if fileStem == "" {
		fileStem = fileName
	}
	return filepath.Join(filepath.Dir(pfxPath), fileStem+".pfxpassword.txt")
}

func applyFileOwnershipAndPermissions(cfg config.CertificateConfiguration, path string) error {
	if runtime.GOOS != "linux" {
		return nil
	}

	ownerUser := strings.TrimSpace(cfg.OwnerUser)
	ownerGroup := strings.TrimSpace(cfg.OwnerGroup)
	permValue := strings.TrimSpace(cfg.FilePermissions)

	if ownerUser == "" && ownerGroup == "" && permValue == "" {
		return nil
	}

	if ownerUser == "" {
		ownerUser = "root"
	}
	if ownerGroup == "" {
		ownerGroup = "root"
	}
	if permValue == "" {
		permValue = "0o600"
	}

	mode, err := parseFileMode(permValue)
	if err != nil {
		return err
	}

	uid, err := resolveUserId(ownerUser)
	if err != nil {
		return err
	}
	gid, err := resolveGroupId(ownerGroup)
	if err != nil {
		return err
	}

	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}

	log.Printf(
		"Applied ownership/permissions to %s (config=%s owner=%s group=%s mode=%s)",
		path,
		cfg.Id,
		ownerUser,
		ownerGroup,
		permValue,
	)

	return nil
}

func parseFileMode(value string) (os.FileMode, error) {
	modeValue, err := strconv.ParseUint(value, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("parse file permissions %q: %w", value, err)
	}
	return os.FileMode(modeValue), nil
}

func resolveUserId(name string) (int, error) {
	if numericID, err := strconv.Atoi(strings.TrimSpace(name)); err == nil {
		if numericID < 0 {
			return 0, fmt.Errorf("user id must be non-negative: %d", numericID)
		}
		return numericID, nil
	}

	u, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("lookup user %q: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, fmt.Errorf("parse uid for user %q: %w", name, err)
	}
	return uid, nil
}

func resolveGroupId(name string) (int, error) {
	if numericID, err := strconv.Atoi(strings.TrimSpace(name)); err == nil {
		if numericID < 0 {
			return 0, fmt.Errorf("group id must be non-negative: %d", numericID)
		}
		return numericID, nil
	}

	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("lookup group %q: %w", name, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, fmt.Errorf("parse gid for group %q: %w", name, err)
	}
	return gid, nil
}
