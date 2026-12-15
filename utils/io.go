package utils

import (
	"os"
	"path/filepath"
	"runtime"
	"time"
)

func FileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func ReadFileBytes(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func WriteFileAtomic(path string, contents []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	tmp, err := os.CreateTemp(dir, "."+base+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()

	cleanup := func(e error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return e
	}

	if err := tmp.Chmod(perm); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(contents); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		return cleanup(err)
	}

	// A Windows file scanner can briefly block replacement. Retry the rename
	// with the same temp file instead of writing another copy.
	err = os.Rename(tmpName, path)
	if runtime.GOOS == "windows" {
		for delay := 100 * time.Millisecond; err != nil && delay <= time.Second; delay *= 2 {
			time.Sleep(delay)
			err = os.Rename(tmpName, path)
		}
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}
