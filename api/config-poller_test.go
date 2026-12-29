package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/certkit-io/certkit-agent/config"
)

// TestPollResponseDecodeKeepsVariablesOffDiskStruct enforces the contract
// that update_variables decodes into the in-memory VariablesByConfigId map
// and never reaches the disk-shaped CertificateConfiguration. If a future
// change accidentally adds UpdateVariables to config.CertificateConfiguration,
// this test fails because the substring would appear in the re-marshaled JSON.
func TestPollResponseDecodeKeepsVariablesOffDiskStruct(t *testing.T) {
	body := []byte(`{
		"updated_certificate_configurations": [
			{
				"config_id": "cfg-1",
				"certificate_id": "cert-1",
				"update_cmd": "echo hi",
				"update_variables": [
					{"name": "DB_PASSWORD", "value": "hunter2"},
					{"name": "API_TOKEN",   "value": "tok"}
				]
			}
		],
		"lock_requested": false
	}`)

	var wire pollResponseWire
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}

	if len(wire.UpdatedCertificateConfigurations) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(wire.UpdatedCertificateConfigurations))
	}

	entry := wire.UpdatedCertificateConfigurations[0]
	if len(entry.UpdateVariables) != 2 {
		t.Fatalf("expected 2 vars on wire entry, got %d", len(entry.UpdateVariables))
	}

	// Re-marshal the disk-shaped CertificateConfiguration and confirm it
	// contains no trace of the variable name/value or the field key.
	diskBytes, err := json.Marshal(entry.CertificateConfiguration)
	if err != nil {
		t.Fatalf("marshal disk struct: %v", err)
	}
	disk := string(diskBytes)
	for _, leak := range []string{"update_variables", "DB_PASSWORD", "hunter2", "API_TOKEN", "tok"} {
		if strings.Contains(disk, leak) {
			t.Fatalf("disk-shaped CertificateConfiguration leaked %q: %s", leak, disk)
		}
	}
}

func TestPollResponseDecodeForceAutodiscover(t *testing.T) {
	body := []byte(`{
		"updated_certificate_configurations": [],
		"lock_requested": false,
		"force_autodiscover": true
	}`)

	var wire pollResponseWire
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}

	if !wire.ForceAutodiscover {
		t.Fatal("expected force_autodiscover to decode as true")
	}
}

// The server writes dates with seven fractional digits and a +00:00 offset.
// The agent sends a run request's date back with every poll and the server
// compares it with its own, so the date has to survive decoding, a trip
// through config.json and encoding again without changing.
func TestPollResponseRunRequestDateSurvivesTheRoundTrip(t *testing.T) {
	body := []byte(`{
		"updated_certificate_configurations": [
			{"config_id": "cfg-1", "run_requested_date": "2026-12-29T16:34:06.1234567+00:00", "run_ignore_window": true},
			{"config_id": "cfg-2", "run_requested_date": null, "run_ignore_window": false}
		]
	}`)

	var wire pollResponseWire
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}

	requested := wire.UpdatedCertificateConfigurations[0].CertificateConfiguration
	if requested.RunRequestedDate == nil || !requested.RunIgnoreWindow {
		t.Fatalf("RunRequestedDate = %v, RunIgnoreWindow = %t, want both decoded", requested.RunRequestedDate, requested.RunIgnoreWindow)
	}
	if none := wire.UpdatedCertificateConfigurations[1].CertificateConfiguration; none.RunRequestedDate != nil {
		t.Fatalf("RunRequestedDate = %v for a configuration with no request, want nil", none.RunRequestedDate)
	}

	savedBytes, err := json.Marshal(requested)
	if err != nil {
		t.Fatalf("marshal as config.json would: %v", err)
	}
	var saved config.CertificateConfiguration
	if err := json.Unmarshal(savedBytes, &saved); err != nil {
		t.Fatalf("unmarshal as config.json would: %v", err)
	}

	sentBack, err := json.Marshal(PollRequestCertificateConfig{RunRequestedDate: saved.RunRequestedDate})
	if err != nil {
		t.Fatalf("marshal poll request: %v", err)
	}
	if !strings.Contains(string(sentBack), `"run_requested_date":"2026-12-29T16:34:06.1234567Z"`) {
		t.Fatalf("poll request does not carry the date unchanged: %s", sentBack)
	}

	withoutRequest, err := json.Marshal(PollRequestCertificateConfig{})
	if err != nil {
		t.Fatalf("marshal poll request: %v", err)
	}
	if strings.Contains(string(withoutRequest), "run_requested_date") {
		t.Fatalf("poll request names a run request the agent never had: %s", withoutRequest)
	}
}
