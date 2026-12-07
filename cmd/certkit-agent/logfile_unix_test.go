//go:build linux || darwin

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestTrimLogFileLeavesSmallFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	contents := []byte("line 1\nline 2\n")
	if err := os.WriteFile(path, contents, 0o644); err != nil {
		t.Fatalf("write log file: %v", err)
	}

	if err := trimLogFile(path, 1024); err != nil {
		t.Fatalf("trimLogFile returned error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if !bytes.Equal(got, contents) {
		t.Fatalf("log file changed: %q", got)
	}
}

func TestTrimLogFileKeepsNewestLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")

	// The agent logs through a file opened in append mode, like this one.
	logFile, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open log file: %v", err)
	}
	defer logFile.Close()

	const maxSize = 4096
	for i := range 500 {
		fmt.Fprintf(logFile, "log line number %04d\n", i)
	}

	if err := trimLogFile(path, maxSize); err != nil {
		t.Fatalf("trimLogFile returned error: %v", err)
	}

	// Logging carries on after the trim, through the handle opened before it.
	fmt.Fprintf(logFile, "logged after the trim\n")

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}

	if len(got) > maxSize/2+len("logged after the trim\n") {
		t.Fatalf("log file is %d bytes after trimming to half of %d", len(got), maxSize)
	}
	// A write that landed at the old end of the file would leave a gap of zero bytes.
	if bytes.IndexByte(got, 0) >= 0 {
		t.Fatal("log file has a gap after trimming")
	}

	lines := bytes.Split(bytes.TrimSuffix(got, []byte("\n")), []byte("\n"))
	if string(lines[len(lines)-1]) != "logged after the trim" {
		t.Fatalf("last line = %q", lines[len(lines)-1])
	}
	if string(lines[len(lines)-2]) != "log line number 0499" {
		t.Fatalf("newest line before the trim = %q", lines[len(lines)-2])
	}
	// The kept part starts at the beginning of a line, not in the middle of one.
	for _, line := range lines[:len(lines)-1] {
		if len(line) != len("log line number 0000") {
			t.Fatalf("partial line kept: %q", line)
		}
	}
}
