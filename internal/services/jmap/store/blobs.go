// Copyright (c) 2026 Proton AG
//
// This file is part of Proton Mail Bridge.
//
// Proton Mail Bridge is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Proton Mail Bridge is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Proton Mail Bridge.  If not, see <https://www.gnu.org/licenses/>.

package store

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type uploadMeta struct {
	Type      string `json:"type"`
	Size      int64  `json:"size"`
	CreatedAt int64  `json:"createdAt"`
}

// SaveUpload persists a newly uploaded JMAP blob and returns its blobId ("u:<hex>").
func (s *Store) SaveUpload(data []byte, contentType string) (string, int64, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", 0, fmt.Errorf("generate upload id: %w", err)
	}
	hexID := hex.EncodeToString(b[:])
	blobID := "u:" + hexID

	if contentType == "" {
		contentType = "application/octet-stream"
	}

	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	dataPath := filepath.Join(s.uploadsDir, hexID+".bin")
	metaPath := filepath.Join(s.uploadsDir, hexID+".json")

	if err := os.WriteFile(dataPath, data, 0o600); err != nil {
		return "", 0, err
	}
	metaBytes, err := json.Marshal(uploadMeta{
		Type:      contentType,
		Size:      int64(len(data)),
		CreatedAt: time.Now().Unix(),
	})
	if err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(metaPath, metaBytes, 0o600); err != nil {
		_ = os.Remove(dataPath)
		return "", 0, err
	}

	return blobID, int64(len(data)), nil
}

// ReadUpload reads a previously uploaded blob ("u:<hex>").
func (s *Store) ReadUpload(blobID string) ([]byte, string, error) {
	hexID, ok := strings.CutPrefix(blobID, "u:")
	if !ok || !isSafeHex(hexID) {
		return nil, "", os.ErrNotExist
	}

	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	data, err := os.ReadFile(filepath.Join(s.uploadsDir, hexID+".bin"))
	if err != nil {
		return nil, "", err
	}

	contentType := "application/octet-stream"
	if metaBytes, err := os.ReadFile(filepath.Join(s.uploadsDir, hexID+".json")); err == nil {
		var m uploadMeta
		if json.Unmarshal(metaBytes, &m) == nil && m.Type != "" {
			contentType = m.Type
		}
	}

	return data, contentType, nil
}

// PruneUploads removes uploaded blobs older than maxAge.
func (s *Store) PruneUploads(maxAge time.Duration) {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	entries, err := os.ReadDir(s.uploadsDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(s.uploadsDir, entry.Name()))
		}
	}
}

// SaveDraftRaw stores the client-uploaded raw RFC 822 bytes for a draft so EmailSubmission/set
// can send it with exact headers/MIME parts intact.
func (s *Store) SaveDraftRaw(messageID string, raw []byte) error {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	return os.WriteFile(filepath.Join(s.draftsDir, hashKey(messageID)+".eml"), raw, 0o600)
}

// ReadDraftRaw retrieves cached raw RFC 822 bytes for a draft, if present.
func (s *Store) ReadDraftRaw(messageID string) ([]byte, bool, error) {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	data, err := os.ReadFile(filepath.Join(s.draftsDir, hashKey(messageID)+".eml"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// DeleteDraftRaw deletes cached raw RFC 822 bytes for a draft.
func (s *Store) DeleteDraftRaw(messageID string) {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	_ = os.Remove(filepath.Join(s.draftsDir, hashKey(messageID)+".eml"))
}

// PutBlobCache caches decrypted RFC 822 or attachment bytes under a bounded LRU disk cache.
func (s *Store) PutBlobCache(key string, data []byte) error {
	if int64(len(data)) > s.blobCacheMaxBytes {
		return nil
	}

	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	path := filepath.Join(s.cacheDir, hashKey(key)+".blob")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}

	s.evictBlobCacheLocked()
	return nil
}

// GetBlobCache reads a cached blob and touches its mtime for LRU ordering.
func (s *Store) GetBlobCache(key string) ([]byte, bool, error) {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	path := filepath.Join(s.cacheDir, hashKey(key)+".blob")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	now := time.Now()
	_ = os.Chtimes(path, now, now)
	return data, true, nil
}

func (s *Store) evictBlobCacheLocked() {
	entries, err := os.ReadDir(s.cacheDir)
	if err != nil {
		return
	}

	type item struct {
		path  string
		size  int64
		mtime time.Time
	}

	var (
		items []item
		total int64
	)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		total += info.Size()
		items = append(items, item{
			path:  filepath.Join(s.cacheDir, entry.Name()),
			size:  info.Size(),
			mtime: info.ModTime(),
		})
	}

	if total <= s.blobCacheMaxBytes {
		return
	}

	// Oldest mtime first.
	slices.SortFunc(items, func(a, b item) int {
		return cmp.Compare(a.mtime.UnixNano(), b.mtime.UnixNano())
	})

	target := s.blobCacheMaxBytes * 80 / 100
	for _, it := range items {
		if total <= target {
			break
		}
		if err := os.Remove(it.path); err == nil {
			total -= it.size
		}
	}
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func isSafeHex(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
