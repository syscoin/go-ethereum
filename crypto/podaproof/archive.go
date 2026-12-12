// Copyright 2026 The go-ethereum Authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package podaproof

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrUnavailable is local availability. It cannot establish that a paired
// block or settlement proof is invalid.
var ErrUnavailable = errors.New("private proof input unavailable")

// Archive stores raw PoDA bytes independently of the canonical chain. A
// reorg changes publication authorization, never the bytes of a content key.
type Archive string

func (a Archive) blobPath(key [33]byte) string {
	return filepath.Join(string(a), hex.EncodeToString(key[:]))
}

// Store authenticates transport before an atomic same-directory rename.
// Membership and the proof statement are checked separately when consumed.
func (a Archive) Store(blob []byte, key [33]byte) error {
	if len(blob) == 0 || len(blob) > MaxSize || VersionHash(blob) != key || a == "" {
		return errors.New("invalid private PoDA archive entry")
	}
	if err := os.MkdirAll(string(a), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(string(a), ".incoming-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(blob); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), a.blobPath(key)); err != nil {
		return err
	}
	d, err := os.Open(string(a))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (a Archive) Read(key [33]byte) ([]byte, error) {
	if a == "" {
		return nil, ErrUnavailable
	}
	path := a.blobPath(key)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxSize {
		return nil, fmt.Errorf("%w: invalid archive file for %x", ErrUnavailable, key)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil || len(b) == 0 || len(b) > MaxSize || VersionHash(b) != key {
		return nil, fmt.Errorf("%w: unreadable or inconsistent PoDA content %x", ErrUnavailable, key)
	}
	return b, nil
}
