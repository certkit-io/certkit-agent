//go:build darwin

package agent

import (
	"fmt"

	"github.com/certkit-io/certkit-agent/config"
)

// Since macOS 11, trust settings can only be changed with an administrator's
// approval on screen, and a background service has no screen to ask on. Apple's
// supported way to trust a root on unattended Macs is an MDM configuration
// profile. So the agent does not manage the trust store on macOS; it reports
// that, along with what to do instead.
const macTrustStoreUnsupportedReason = "The agent cannot manage the macOS trust store: macOS does not let a background service change certificate trust settings. " +
	"Install this root CA with an MDM configuration profile, or trust it by hand with: " +
	"sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <root-ca.pem>"

func privateCaTrustStoreUnsupportedReason() string {
	return macTrustStoreUnsupportedReason
}

func isRootCaTrusted(_ config.PrivateCAConfig) (bool, error) {
	return false, fmt.Errorf("private CA trust store management is not supported on macOS")
}

func installRootCa(_ config.PrivateCAConfig) error {
	return fmt.Errorf("private CA trust store management is not supported on macOS")
}
