package install

import (
	"reflect"
	"strings"
	"testing"
)

func TestLaunchdPlistRoundTripsTheServiceCommandLine(t *testing.T) {
	plist := renderLaunchdPlist(
		"io.certkit.agent",
		"/usr/local/bin/certkit-agent",
		"/etc/certkit-agent/config.json",
		"/var/log/certkit-agent.log",
	)

	arguments, err := launchdProgramArguments([]byte(plist))
	if err != nil {
		t.Fatalf("launchdProgramArguments returned error: %v", err)
	}

	want := []string{
		"/usr/local/bin/certkit-agent",
		"run",
		"--config", "/etc/certkit-agent/config.json",
		"--log-file", "/var/log/certkit-agent.log",
	}
	if !reflect.DeepEqual(arguments, want) {
		t.Fatalf("arguments = %q, want %q", arguments, want)
	}
}

func TestLaunchdPlistContents(t *testing.T) {
	plist := renderLaunchdPlist(
		"io.certkit.agent",
		"/usr/local/bin/certkit-agent",
		"/etc/certkit-agent/config.json",
		"/var/log/certkit-agent.log",
	)

	for _, want := range []string{
		"<key>Label</key>\n\t<string>io.certkit.agent</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<key>PATH</key>\n\t\t<string>" + launchdServicePath + "</string>",
		"<key>StandardOutPath</key>\n\t<string>/var/log/certkit-agent.log</string>",
		"<key>StandardErrorPath</key>\n\t<string>/var/log/certkit-agent.log</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("property list is missing %q:\n%s", want, plist)
		}
	}
}

// Paths go into the property list as XML text and must come back unchanged.
func TestLaunchdPlistEscapesPaths(t *testing.T) {
	exePath := `/Applications/Cert & Kit/<bin>/certkit-agent`
	configPath := `/Library/Application Support/Cert "Kit"/config.json`

	plist := renderLaunchdPlist("io.certkit.agent", exePath, configPath, "/var/log/it's.log")
	if strings.Contains(plist, "Cert & Kit") {
		t.Fatalf("expected & to be escaped in the property list:\n%s", plist)
	}

	arguments, err := launchdProgramArguments([]byte(plist))
	if err != nil {
		t.Fatalf("launchdProgramArguments returned error: %v", err)
	}
	if arguments[0] != exePath {
		t.Errorf("binary path = %q, want %q", arguments[0], exePath)
	}
	if got := argumentAfter(arguments, "--config"); got != configPath {
		t.Errorf("config path = %q, want %q", got, configPath)
	}
	if got := argumentAfter(arguments, "--log-file"); got != "/var/log/it's.log" {
		t.Errorf("log path = %q, want %q", got, "/var/log/it's.log")
	}
}

// The PATH key lives in a nested dict; its value must not be mistaken for a
// program argument, whichever order launchd keys are written in.
func TestLaunchdProgramArgumentsIgnoresOtherKeys(t *testing.T) {
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin</string>
	</dict>
	<key>WatchPaths</key>
	<array>
		<string>/etc/not-an-argument</string>
	</array>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/agent</string>
		<string>run</string>
	</array>
	<key>Label</key>
	<string>io.certkit.agent</string>
</dict>
</plist>`

	arguments, err := launchdProgramArguments([]byte(plist))
	if err != nil {
		t.Fatalf("launchdProgramArguments returned error: %v", err)
	}
	want := []string{"/opt/agent", "run"}
	if !reflect.DeepEqual(arguments, want) {
		t.Fatalf("arguments = %q, want %q", arguments, want)
	}
}

func TestLaunchdProgramArgumentsMissing(t *testing.T) {
	plist := `<plist version="1.0"><dict><key>Label</key><string>io.certkit.agent</string></dict></plist>`
	if _, err := launchdProgramArguments([]byte(plist)); err == nil {
		t.Fatal("expected an error for a property list without ProgramArguments")
	}
	if _, err := launchdProgramArguments([]byte("not a property list <")); err == nil {
		t.Fatal("expected an error for text that is not a property list")
	}
}

func TestArgumentAfter(t *testing.T) {
	arguments := []string{"/usr/local/bin/certkit-agent", "run", "--config", "/etc/a.json", "--log-file=/var/log/a.log", "--key"}

	if got := argumentAfter(arguments, "--config"); got != "/etc/a.json" {
		t.Errorf("--config = %q, want /etc/a.json", got)
	}
	if got := argumentAfter(arguments, "--log-file"); got != "/var/log/a.log" {
		t.Errorf("--log-file = %q, want /var/log/a.log", got)
	}
	// A flag that is last on the command line has no value.
	if got := argumentAfter(arguments, "--key"); got != "" {
		t.Errorf("--key = %q, want empty", got)
	}
	if got := argumentAfter(arguments, "--missing"); got != "" {
		t.Errorf("--missing = %q, want empty", got)
	}
}

func TestValidateLaunchdLabel(t *testing.T) {
	good := []string{"io.certkit.agent", "io.certkit.edge-agent", "certkit_agent2"}
	bad := []string{"", "io.certkit/agent", "../agent", "io.certkit agent", "io.certkit.agent\n"}

	for _, label := range good {
		if err := validateLaunchdLabel(label); err != nil {
			t.Errorf("expected %q to be valid: %v", label, err)
		}
	}
	for _, label := range bad {
		if err := validateLaunchdLabel(label); err == nil {
			t.Errorf("expected %q to be invalid", label)
		}
	}
}

func TestDarwinServicePaths(t *testing.T) {
	if got := darwinPlistPath("io.certkit.agent"); got != "/Library/LaunchDaemons/io.certkit.agent.plist" {
		t.Errorf("plist path = %q", got)
	}
	if got := darwinLogPath(DefaultDarwinServiceName); got != "/var/log/certkit-agent.log" {
		t.Errorf("default log path = %q", got)
	}
	// A second agent on the same Mac gets a log of its own.
	if got := darwinLogPath("io.certkit.edge-agent"); got != "/var/log/io.certkit.edge-agent.log" {
		t.Errorf("custom log path = %q", got)
	}
}
