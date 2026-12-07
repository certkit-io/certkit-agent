//go:build !linux

package agent

import "crypto/x509"

// Windows and macOS hand every verification to the operating system (nil roots
// = platform verifier: CryptoAPI on Windows, the Security framework on macOS),
// so newly trusted private CA roots are always visible and no fresh load is
// needed.
func freshSystemRoots() *x509.CertPool {
	return nil
}
