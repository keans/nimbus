// Package atomicfile replaces files so that readers see the old or the new
// content, never a partial write.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Write replaces path with data and mode: it writes a temporary file in the
// same directory, syncs it and renames it over path. On failure path is
// unchanged and the temporary file is removed.
func Write(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
