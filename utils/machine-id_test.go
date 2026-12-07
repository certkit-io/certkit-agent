//go:build !windows

package utils

import "testing"

func TestParseIOPlatformUUID(t *testing.T) {
	// Shape of the output of: ioreg -rd1 -c IOPlatformExpertDevice
	output := `+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000272, registered, matched, active, busy 0 (5 ms), retain 39>
    {
      "IOPolledInterface" = "AppleARMWatchdogTimerHibernateHandler is not serializable"
      "IOPlatformUUID" = "9C1A2B3C-4D5E-6F70-8192-A3B4C5D6E7F8"
      "IOPlatformSerialNumber" = "C02XXXXXXXXX"
      "manufacturer" = <"Apple Inc.">
    }
`

	uuid, err := parseIOPlatformUUID(output)
	if err != nil {
		t.Fatalf("parseIOPlatformUUID returned error: %v", err)
	}
	if uuid != "9C1A2B3C-4D5E-6F70-8192-A3B4C5D6E7F8" {
		t.Fatalf("uuid = %q", uuid)
	}
}

func TestParseIOPlatformUUIDMissing(t *testing.T) {
	for _, output := range []string{
		"",
		`"IOPlatformSerialNumber" = "C02XXXXXXXXX"`,
		`"IOPlatformUUID" = ""`,
	} {
		if uuid, err := parseIOPlatformUUID(output); err == nil {
			t.Errorf("expected an error for %q, got %q", output, uuid)
		}
	}
}
