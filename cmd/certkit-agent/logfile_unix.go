//go:build linux || darwin

package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

// logFileMaxSize is how large a log file may grow before it is trimmed.
const logFileMaxSize = 5 * 1024 * 1024

// logToFile sends the agent's log output to a file instead of stdout and keeps
// that file from growing without bound. Nothing else rotates it. The macOS
// service runs this way, because launchd, unlike systemd, keeps no log of what
// a service prints.
func logToFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create directory for log file %s: %w", path, err)
	}

	// The file is opened in append mode so that it can be trimmed while it is
	// in use; see trimLogFile.
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", path, err)
	}
	// The log holds the output of update commands, so it should not be readable
	// by everyone. launchd creates the file as 0644 for the service's stdout
	// before the agent starts, so the mode is set here rather than left to
	// whoever creates the file first.
	if err := file.Chmod(0o640); err != nil {
		file.Close()
		return fmt.Errorf("set permissions on log file %s: %w", path, err)
	}
	log.SetOutput(file)

	// Trim once at startup as well as every hour. An agent that keeps failing
	// at startup is restarted every few seconds and never lives for an hour.
	if err := trimLogFile(path, logFileMaxSize); err != nil {
		log.Printf("Warning: failed to trim log file %s: %v", path, err)
	}
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			if err := trimLogFile(path, logFileMaxSize); err != nil {
				log.Printf("Warning: failed to trim log file %s: %v", path, err)
			}
		}
	}()

	return nil
}

// trimLogFile cuts a log file that has grown past maxSize down to its newest
// half. The file is rewritten in place and stays the same file, so everything
// that has it open in append mode (the agent, and launchd for the service's
// stdout and stderr) carries on writing at its new end. A line logged while
// the file is being rewritten can be lost or garbled.
func trimLogFile(path string, maxSize int64) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() <= maxSize {
		return nil
	}

	file, err := os.Open(path)
	if err != nil {
		return err
	}
	newest := make([]byte, maxSize/2)
	n, err := file.ReadAt(newest, info.Size()-int64(len(newest)))
	file.Close()
	if err != nil && err != io.EOF {
		return err
	}
	newest = newest[:n]

	// The part that is kept almost always starts in the middle of a line.
	if lineEnd := bytes.IndexByte(newest, '\n'); lineEnd >= 0 {
		newest = newest[lineEnd+1:]
	}

	return os.WriteFile(path, newest, info.Mode().Perm())
}
