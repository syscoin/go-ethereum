// Copyright 2024 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package build

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// HashFolder iterates all files under the given directory, computing the hash
// of each. Exclusions are paths relative to folder.
func HashFolder(folder string, excludes []string) (map[string][32]byte, error) {
	res := make(map[string][32]byte)
	// SYSCOIN BEGIN: Generation checks run from multiple module roots. Match
	// exact relative paths, skipping a subtree only at its directory entry.
	relative := make([]string, len(excludes))
	for i, path := range excludes {
		relative[i] = filepath.Clean(filepath.FromSlash(path))
	}
	err := filepath.WalkDir(folder, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		if slices.Contains(relative, rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// SYSCOIN END: Folder-relative exclusions and traversal errors.
		if !d.Type().IsRegular() {
			return nil
		}
		// Regular file found, hash it
		f, err := os.OpenFile(path, os.O_RDONLY, 0666)
		if err != nil {
			return err
		}
		hasher := sha256.New()
		// SYSCOIN: Bound file descriptors even for a complete module walk.
		_, copyErr := io.Copy(hasher, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		res[path] = [32]byte(hasher.Sum(nil))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// DiffHashes compares two maps of file hashes and returns the changed files.
func DiffHashes(a map[string][32]byte, b map[string][32]byte) []string {
	var updates []string

	for file := range a {
		if _, ok := b[file]; !ok || a[file] != b[file] {
			updates = append(updates, file)
		}
	}
	for file := range b {
		if _, ok := a[file]; !ok {
			updates = append(updates, file)
		}
	}
	slices.Sort(updates)
	return updates
}
