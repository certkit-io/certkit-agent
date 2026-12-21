//go:build windows

package agent

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/certkit-io/certkit-agent/api"
	"github.com/certkit-io/certkit-agent/config"
	"github.com/certkit-io/certkit-agent/utils"
)

type windowsSyncConfig struct {
	serviceName string
	applyFn     func(thumbprint string) (string, error)
}

func synchronizeWindowsServiceCert(cfg config.CertificateConfiguration, change ConfigChange, svc windowsSyncConfig) api.AgentConfigStatusUpdate {
	status := api.AgentConfigStatusUpdate{
		ConfigId:       cfg.Id,
		LastStatusDate: time.Now().UTC(),
	}

	if cfg.Id == "" || cfg.CertificateId == "" {
		log.Printf("Skipping %s config with missing ids (config_id=%s, certificate_id=%s)", svc.serviceName, cfg.Id, cfg.CertificateId)
		return api.AgentConfigStatusUpdate{}
	}

	thumbprint := normalizeThumbprint(cfg.LatestCertificateSha1)
	if thumbprint == "" {
		status.Status = statusErrorGeneral
		status.Message = "Error: no thumbprint found in configuration"
		return status
	}

	resumeApply := cfg.LastStatus == statusWaitingWindow

	exists, err := certInStore(thumbprint)
	if err != nil {
		status.Status = statusErrorGeneral
		status.Message = fmt.Sprintf("Error checking certificate store: %v", err)
		return status
	}
	needsFetch := !exists

	shouldFetch := needsFetch
	shouldApply := needsFetch || change.Changed || resumeApply

	// Only a force sync with no known work gets this far outside the window
	// (see synchronizeCertificate).
	if (shouldFetch || shouldApply) && outsideDeployWindow(cfg.UpdateWindow) {
		log.Printf("Waiting on %s synchronization for config %s: certificate is not in the store, outside deploy window: %q", svc.serviceName, cfg.Id, cfg.UpdateWindow)
		status.Status = statusWaitingWindow
		status.Message = "Waiting for deploy window to finish synchronization."
		return status
	}

	importedPfx := false
	if shouldFetch {
		log.Printf("Fetching new %s PFX for config %s and certificate %s", svc.serviceName, cfg.Id, cfg.CertificateId)
		resp, err := api.FetchPfx(cfg.Id, cfg.CertificateId)
		if err != nil {
			status.Status = statusErrorGetCert
			status.Message = fmt.Sprintf("Error fetching PFX: %v", err)
			log.Print(status.Message)
			return status
		}
		if resp == nil || len(resp.PfxBytes) == 0 {
			status.Status = statusErrorGetCert
			status.Message = "Error: no issued PFX returned"
			return status
		}

		if err := importPfxBytesToStore(resp.PfxBytes, resp.Password); err != nil {
			status.Status = statusErrorWriteCert
			status.Message = fmt.Sprintf("Error importing PFX: %v", err)
			return status
		}
		importedPfx = true

		if err := setCertFriendlyName(thumbprint, cfg.CertificateId); err != nil {
			log.Printf("Warning: failed to set certificate friendly name: %v", err)
		}
	}

	appliedCert := false
	if shouldApply {
		out, err := svc.applyFn(thumbprint)
		if err != nil {
			status.Status = statusErrorUpdateCmd
			// Surface both like synchronize.go's runUpdateCommand path:
			// some applyFns return a bare *exec.ExitError with the actual
			// PowerShell error text in `out` (e.g. WindowsCertStore via
			// RunPowerShellViaStdin), while others wrap output into `err`
			// already (IIS / RRAS / RDP via RunPowerShell) and pass an
			// empty `out`. Including `out` only when non-empty keeps the
			// wrapped-err callers from duplicating their output.
			if strings.TrimSpace(out) != "" {
				status.Message = fmt.Sprintf("Error applying %s certificate: %v\n%s", svc.serviceName, err, out)
			} else {
				status.Message = fmt.Sprintf("Error applying %s certificate: %v", svc.serviceName, err)
			}
			return status
		}
		if out != "" {
			status.Message = out
		}
		appliedCert = true
	}

	if importedPfx {
		if err := cleanupOldCertKitCerts(cfg.CertificateId); err != nil {
			log.Printf("Warning: failed to clean up old certificates: %v", err)
		}
	}

	if importedPfx || appliedCert {
		log.Printf("%s synchronization complete for (config=%s). (imported_pfx=%t, applied_cert=%t)", svc.serviceName, cfg.Id, importedPfx, appliedCert)
	} else {
		// Nothing was done, so a standing failure must not be overwritten
		// with SYNCED — it sticks until the configuration is saved again on
		// the server or the certificate rotates.
		if isErrorStatus(cfg.LastStatus) {
			log.Printf("%s configuration (config=%s) unchanged since last failure (%s); leaving status as-is.", svc.serviceName, cfg.Id, cfg.LastStatus)
			return api.AgentConfigStatusUpdate{}
		}
		log.Printf("%s configuration (config=%s) synchronization checks complete.  No action taken, everything up to date.", svc.serviceName, cfg.Id)
	}

	status.Status = statusSynced
	return status
}

func normalizeThumbprint(value string) string {
	value = strings.TrimSpace(value)
	value = strings.ReplaceAll(value, " ", "")
	return strings.ToUpper(value)
}

func certInStore(thumbprint string) (bool, error) {
	script := fmt.Sprintf(`
$thumb = '%s'
Test-Path ("Cert:\LocalMachine\My\" + $thumb)
`, escapePowerShellString(thumbprint))
	out, err := utils.RunPowerShell(script)
	logPowerShellOutput("certInStore", out)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(out), "True"), nil
}

func importPfxToStore(pfxPath, password string) error {
	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$pfxPath = '%s'
$password = ConvertTo-SecureString -String '%s' -AsPlainText -Force
Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation 'Cert:\LocalMachine\My' -Password $password | Out-Null

# Schannel needs the intermediates locally when issuer downloads are blocked.
try {
    $pfx = Get-PfxData -FilePath $pfxPath -Password $password
    if (-not $pfx.OtherCertificates) { return }

    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("CA","LocalMachine")
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($cert in $pfx.OtherCertificates) {
        # Keep cross-signed CAs, even when their name contains "Root".
        if ($cert.Subject -eq $cert.Issuer -or $cert.HasPrivateKey) { continue }
        if (-not $cert.Extensions['2.5.29.19'].CertificateAuthority) { continue }
        if (Test-Path "Cert:\LocalMachine\CA\$($cert.Thumbprint)") { continue }
        $store.Add($cert)
    }
} catch {
    Write-Warning "Could not install intermediate certificates: $($_.Exception.Message)"
} finally {
    if ($store) { $store.Close() }
}
`, escapePowerShellString(pfxPath), escapePowerShellString(password))
	out, err := utils.RunPowerShell(script)
	logPowerShellOutput("importPfxToStore", out)
	return err
}

func importPfxBytesToStore(pfxBytes []byte, password string) error {
	if len(pfxBytes) == 0 {
		return fmt.Errorf("missing PFX payload")
	}

	tempFile, err := os.CreateTemp("", "certkit-*.pfx")
	if err != nil {
		return fmt.Errorf("create temp pfx: %w", err)
	}
	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if _, err := tempFile.Write(pfxBytes); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temp pfx: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temp pfx: %w", err)
	}

	return importPfxToStore(tempPath, password)
}

func escapePowerShellString(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}

func setCertFriendlyName(thumbprint, certificateId string) error {
	thumbprint = normalizeThumbprint(thumbprint)
	if thumbprint == "" {
		return fmt.Errorf("missing thumbprint for setting friendly name")
	}

	script := fmt.Sprintf(`
$thumb = '%s'
$certId = '%s'

$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My","LocalMachine")
$store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)

try {
    $matches = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $thumb, $false)
    if ($matches.Count -gt 0) {
        $cert = $matches[0]
        $expDate = $cert.NotAfter.ToString("yyyy-MM-dd")
        $cert.FriendlyName = "CertKit $certId Expires $expDate"
        Write-Host "Set friendly name: CertKit $certId Expires $expDate"
    } else {
        Write-Host "Warning: certificate $thumb not found in store for friendly name update"
    }
} finally {
    $store.Close()
}
`, escapePowerShellString(thumbprint), escapePowerShellString(certificateId))

	out, err := utils.RunPowerShell(script)
	logPowerShellOutput("setCertFriendlyName", out)
	return err
}

func cleanupOldCertKitCerts(certificateId string) error {
	if certificateId == "" {
		return fmt.Errorf("missing certificate id for cleanup")
	}

	script := fmt.Sprintf(`
$prefix = 'CertKit %s '

$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My","LocalMachine")
$store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)

try {
    $certs = $store.Certificates | Where-Object { $_.FriendlyName -like "$prefix*" } |
        Sort-Object NotAfter -Descending

    if ($certs.Count -le 2) {
        Write-Host "Found $($certs.Count) CertKit cert(s) for %s, nothing to clean up."
        return
    }

    $toRemove = $certs | Select-Object -Skip 2
    foreach ($old in $toRemove) {
        Write-Host "Removing old CertKit cert: $($old.Thumbprint) ($($old.FriendlyName))"
        $store.Remove($old)
    }

    Write-Host "Cleaned up $($toRemove.Count) old cert(s), kept newest 2."
} finally {
    $store.Close()
}
`, escapePowerShellString(certificateId), escapePowerShellString(certificateId))

	out, err := utils.RunPowerShell(script)
	logPowerShellOutput("cleanupOldCertKitCerts", out)
	return err
}

func logPowerShellOutput(name, output string) {
	output = strings.TrimSpace(output)
	if output == "" {
		return
	}
	log.Printf("PowerShell (%s): %s", name, output)
}
