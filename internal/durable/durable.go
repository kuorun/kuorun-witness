// Package durable replaces files so that a power loss leaves either the old
// contents or the new ones.
package durable

import (
	"os"
	"path/filepath"
)

const unfinished = ".pending"

// Write replaces path with data. It returns once both the file and its
// directory entry have been synced.
func Write(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, unfinished)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closing := f.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return SyncDir(dir)
}

// Discard removes what interrupted writes left in dir. Nothing else can be
// writing there.
func Discard(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, unfinished+"*"))
	for _, path := range left {
		os.Remove(path)
	}
}

// SyncDir makes created, renamed and removed names in dir durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
