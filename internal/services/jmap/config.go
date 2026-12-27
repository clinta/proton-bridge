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

package jmap

import (
	"os"
	"strconv"
	"strings"

	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
)

const (
	EnvListenAddr    = "PROTON_BRIDGE_JMAP_LISTEN"
	EnvBaseURL       = "PROTON_BRIDGE_JMAP_BASE_URL"
	EnvBlobCacheMB   = "PROTON_BRIDGE_JMAP_BLOB_CACHE_MB"
	EnvBackfillMax   = "PROTON_BRIDGE_JMAP_BACKFILL_CONCURRENCY"
	EnvThreadingMode = "PROTON_BRIDGE_JMAP_THREADING"

	defaultBlobCacheMB = 512
	defaultBackfillMax = 6
)

// Config holds runtime configuration for the JMAP HTTP server.
// All fields are sourced from environment variables so vault.enc remains upstream-compatible.
type Config struct {
	// ListenAddr is the TCP address for the JMAP HTTP server (e.g. ":8080" or "127.0.0.1:8080").
	// When empty, JMAP is disabled.
	ListenAddr string

	// BaseURL optionally overrides the external origin advertised in /.well-known/jmap and
	// /jmap/session (e.g. "https://jmap.clinta.me") when sitting behind a TLS-terminating proxy.
	// When empty, the origin is derived from X-Forwarded-Proto/X-Forwarded-Host or Host.
	BaseURL string

	// DataDir is the rebuildable root directory under XDG_DATA_HOME for SQLite indexes and blobs.
	DataDir string

	// BlobCacheMaxBytes caps the per-user on-disk decrypted blob cache.
	BlobCacheMaxBytes int64

	// BackfillConcurrency limits global concurrent GetMessage calls across all accounts
	// during background full-history body indexing.
	BackfillConcurrency int

	// ThreadingMode controls how JMAP threadId values are assigned:
	//   - "proton" (default): use Proton's server-assigned ConversationID
	//   - "references": strict RFC 5322 Message-ID / In-Reply-To / References threading
	ThreadingMode string
}

// ConfigFromEnv loads JMAP server configuration from environment variables.
func ConfigFromEnv(dataDir string) Config {
	cfg := Config{
		ListenAddr:          strings.TrimSpace(os.Getenv(EnvListenAddr)),
		BaseURL:             strings.TrimRight(strings.TrimSpace(os.Getenv(EnvBaseURL)), "/"),
		DataDir:             dataDir,
		BlobCacheMaxBytes:   defaultBlobCacheMB * 1024 * 1024,
		BackfillConcurrency: defaultBackfillMax,
		ThreadingMode:       store.NormalizeThreadingMode(os.Getenv(EnvThreadingMode)),
	}

	if v := strings.TrimSpace(os.Getenv(EnvBlobCacheMB)); v != "" {
		if mb, err := strconv.ParseInt(v, 10, 64); err == nil && mb > 0 {
			cfg.BlobCacheMaxBytes = mb * 1024 * 1024
		}
	}

	if v := strings.TrimSpace(os.Getenv(EnvBackfillMax)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.BackfillConcurrency = n
		}
	}

	return cfg
}

// Enabled reports whether the JMAP server is configured to run.
func (c Config) Enabled() bool {
	return c.ListenAddr != ""
}
