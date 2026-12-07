package install

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// The macOS service is a launchd daemon described by a property list in
// /Library/LaunchDaemons. This file builds and reads that property list; the
// code that talks to launchd is in darwin.go.

const (
	// On macOS the service name is the launchd label, which by convention is a
	// reverse DNS name.
	DefaultDarwinServiceName = "io.certkit.agent"
	DefaultDarwinConfigPath  = "/etc/certkit-agent/config.json"
	DefaultDarwinLogPath     = "/var/log/certkit-agent.log"

	darwinLaunchDaemonDir = "/Library/LaunchDaemons"
)

// launchdServicePath is the PATH the service runs with, which the update
// commands it starts inherit. launchd gives a daemon only
// /usr/bin:/bin:/usr/sbin:/sbin, so tools installed under /usr/local or by
// Homebrew (nginx, haproxy, aws, kubectl) would not be found. The system
// directories stay first so that a tool macOS ships itself (bash, curl,
// openssl) is never replaced by a copy from a directory that a non-root user
// may be able to write to.
const launchdServicePath = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin"

// darwinPlistPath returns where the property list of a service is installed.
func darwinPlistPath(serviceName string) string {
	return darwinLaunchDaemonDir + "/" + serviceName + ".plist"
}

// darwinLogPath returns the log file of a service. The default service logs to
// /var/log/certkit-agent.log. Any other service name gets a file of its own, so
// two agents on one Mac do not share a log.
func darwinLogPath(serviceName string) string {
	if serviceName == DefaultDarwinServiceName {
		return DefaultDarwinLogPath
	}
	return "/var/log/" + serviceName + ".log"
}

// validateLaunchdLabel checks a service name before it is used as a launchd
// label and as the name of a file in /Library/LaunchDaemons.
func validateLaunchdLabel(label string) error {
	if label == "" {
		return fmt.Errorf("service name is empty")
	}
	for _, r := range label {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		if !isLetter && !isDigit && r != '.' && r != '-' && r != '_' {
			return fmt.Errorf("service name %q may only contain letters, digits, '.', '-' and '_'", label)
		}
	}
	return nil
}

// renderLaunchdPlist builds the property list of the agent service.
//
//   - RunAtLoad starts the agent at boot and as soon as the service is loaded.
//   - KeepAlive restarts the agent whenever it exits, whatever its exit code.
//     Self-update relies on this: the agent exits and launchd starts the new
//     binary.
//   - The agent writes its own log file (--log-file). StandardOutPath and
//     StandardErrorPath point at the same file so that anything the agent
//     prints outside of its logger, such as a crash report, ends up there too.
func renderLaunchdPlist(label, exePath, configPath, logPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[1]s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[2]s</string>
		<string>run</string>
		<string>--config</string>
		<string>%[3]s</string>
		<string>--log-file</string>
		<string>%[4]s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>%[5]s</string>
	</dict>
	<key>StandardOutPath</key>
	<string>%[4]s</string>
	<key>StandardErrorPath</key>
	<string>%[4]s</string>
</dict>
</plist>
`, xmlEscape(label), xmlEscape(exePath), xmlEscape(configPath), xmlEscape(logPath), xmlEscape(launchdServicePath))
}

func xmlEscape(value string) string {
	var escaped bytes.Buffer
	// Writing to a bytes.Buffer cannot fail.
	_ = xml.EscapeText(&escaped, []byte(value))
	return escaped.String()
}

// launchdProgramArguments returns the ProgramArguments of a launchd property
// list: the command line the service runs.
func launchdProgramArguments(plist []byte) ([]string, error) {
	decoder := xml.NewDecoder(bytes.NewReader(plist))

	// A property list dict is a flat run of <key>name</key> elements, each
	// followed by the value of that key. So walk the elements in order: find
	// the ProgramArguments key, then collect the <string> elements of the
	// <array> that follows it.
	lastKey := ""
	inArguments := false
	arguments := make([]string, 0)
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse property list: %w", err)
		}

		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "key":
				if err := decoder.DecodeElement(&lastKey, &element); err != nil {
					return nil, fmt.Errorf("parse property list key: %w", err)
				}
			case "array":
				if lastKey == "ProgramArguments" {
					inArguments = true
				}
			case "string":
				if inArguments {
					var argument string
					if err := decoder.DecodeElement(&argument, &element); err != nil {
						return nil, fmt.Errorf("parse ProgramArguments: %w", err)
					}
					arguments = append(arguments, argument)
				}
			}
		case xml.EndElement:
			if inArguments && element.Name.Local == "array" {
				return arguments, nil
			}
		}
	}

	return nil, fmt.Errorf("ProgramArguments not found")
}

// argumentAfter returns the value of a flag on a command line, given either as
// "--flag value" or as "--flag=value". It returns "" when the flag is not there.
func argumentAfter(arguments []string, flagName string) string {
	for i, argument := range arguments {
		if argument == flagName && i+1 < len(arguments) {
			return arguments[i+1]
		}
		if value, found := strings.CutPrefix(argument, flagName+"="); found {
			return value
		}
	}
	return ""
}
