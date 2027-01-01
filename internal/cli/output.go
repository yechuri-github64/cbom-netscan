// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// checkOutput fails early, before any parsing, when the output would replace
// the input backup or an existing file without --force.
func checkOutput(in, out string, force bool) error {
	outInfo, err := os.Stat(out)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if inInfo, err := os.Stat(in); err == nil && os.SameFile(inInfo, outInfo) {
		return fmt.Errorf("output file %s is the input backup; refusing to overwrite it", out)
	}
	if !force {
		return fmt.Errorf("output file %s already exists; use --force to overwrite it", out)
	}
	return nil
}

// outputMode is the permission for CBOM files: a CBOM describes a device's
// crypto, certificates, and VPN tunnels, so it is readable by its owner only.
const outputMode = 0o600

// writeOutput writes data to path with mode 0600. Without force the file is
// created with O_EXCL, so a file (or symlink) that appeared after
// checkOutput is still not replaced. With force, see replaceFile.
func writeOutput(path string, data []byte, force bool) error {
	if force {
		return replaceFile(path, data)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputMode)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("output file %s already exists; use --force to overwrite it", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// replaceFile writes data to a new temporary file (mode 0600) in path's
// directory, syncs it, and renames it over path. On Linux and macOS the
// rename is atomic (readers see the old file or the complete new one), and
// the directory is synced afterwards so the rename survives a crash. On
// Windows, where a rename over an existing file is not guaranteed atomic
// and a directory cannot be synced, it is best-effort. Either way a failed
// write leaves the old file as it was, and a symlink at path is replaced by
// the new file, not followed, so --force cannot be used to overwrite
// whatever it points to.
func replaceFile(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(outputMode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDirAfterRename(filepath.Dir(path))
}

// syncDirAfterRename is syncDir; tests replace it to check that it runs, on
// the right directory, after the rename.
var syncDirAfterRename = syncDir

// syncDir flushes a directory's entries to disk, so a rename in it is
// durable. Windows cannot open a directory for syncing, so it is skipped
// there, as are file systems that do not support syncing a directory.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("output written, but syncing its directory failed: %w", err)
	}
	return nil
}
