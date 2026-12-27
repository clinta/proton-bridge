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
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	_ "github.com/mattn/go-sqlite3"
)

const (
	schemaVersion       = "3"
	maxRetainedChanges  = 50000
	defaultBlobCacheMax = 512 * 1024 * 1024
)

// ErrCannotCalculateChanges indicates a client presented a stale, unknown, or wrong-epoch state token.
var ErrCannotCalculateChanges = errors.New("cannotCalculateChanges")

// ChangePage represents the result of a JMAP /changes lookup.
type ChangePage struct {
	OldState       string
	NewState       string
	HasMoreChanges bool
	Created        []string
	Updated        []string
	Destroyed      []string
}

// Store is the per-user rebuildable SQLite + FTS5 index and blob cache.
type Store struct {
	dir               string
	uploadsDir        string
	draftsDir         string
	cacheDir          string
	blobCacheMaxBytes int64

	db            *sql.DB
	writeMu       sync.Mutex
	blobMu        sync.Mutex
	epoch         string
	threadingMode string
}

// Open initializes or opens a user's JMAP SQLite store and blob directories under dir.
func Open(dir string, blobCacheMaxBytes int64) (*Store, error) {
	if blobCacheMaxBytes <= 0 {
		blobCacheMaxBytes = defaultBlobCacheMax
	}

	uploadsDir := filepath.Join(dir, "uploads")
	draftsDir := filepath.Join(dir, "drafts")
	cacheDir := filepath.Join(dir, "cache")

	for _, d := range []string{dir, uploadsDir, draftsDir, cacheDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create jmap store dir %s: %w", d, err)
		}
	}

	dbPath := filepath.Join(dir, "index.db")
	dsn := fmt.Sprintf("file:%s?_busy_timeout=5000&_journal_mode=WAL&_foreign_keys=on&_synchronous=NORMAL", dbPath)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open jmap sqlite db: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)

	s := &Store{
		dir:               dir,
		uploadsDir:        uploadsDir,
		draftsDir:         draftsDir,
		cacheDir:          cacheDir,
		blobCacheMaxBytes: blobCacheMaxBytes,
		db:                db,
		threadingMode:     ThreadingProton,
	}

	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return s, nil
}

// Close closes the underlying SQLite connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Epoch returns the random per-database epoch prefix used in state tokens.
func (s *Store) Epoch() string {
	return s.epoch
}

// FormatState encodes a monotonic sequence into an epoch-scoped JMAP state string.
func (s *Store) FormatState(seq int64) string {
	return s.epoch + ":" + strconv.FormatInt(seq, 10)
}

// ParseState validates and extracts the sequence number from an epoch-scoped state string.
func (s *Store) ParseState(state string) (int64, bool) {
	prefix, rest, ok := strings.Cut(state, ":")
	if !ok || prefix != s.epoch {
		return 0, false
	}
	seq, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || seq < 0 {
		return 0, false
	}
	return seq, true
}

func (s *Store) initSchema() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if _, err := s.db.Exec(schemaSQL); err != nil {
		return fmt.Errorf("init jmap sqlite schema (ensure -tags sqlite_fts5): %w", err)
	}
	// Idempotent migration for databases created before signed_verified was added.
	_, _ = s.db.Exec(`ALTER TABLE contacts ADD COLUMN signed_verified INTEGER NOT NULL DEFAULT 1`)

	var epoch string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = 'epoch'`).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return fmt.Errorf("generate jmap epoch: %w", err)
		}
		epoch = hex.EncodeToString(b[:])
		if _, err := s.db.Exec(`INSERT INTO meta(key, value) VALUES('epoch', ?), ('schema_version', ?)`, epoch, schemaVersion); err != nil {
			return fmt.Errorf("insert jmap meta: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("read jmap epoch: %w", err)
	}

	// Schema v2 aligns FTS5 rowids 1:1 with parent table rowids so FTS updates/deletes
	// run in O(log N) via WHERE rowid = ? instead of O(N) full-table scans on unindexed IDs.
	// Schema v3 ensures every active email belongs to at least one exposed JMAP mailbox (RFC 8621 §4.1.1).
	var curVer string
	_ = s.db.QueryRow(`SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&curVer)
	if curVer != schemaVersion {
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("begin jmap schema migration: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		if curVer == "" || curVer == "1" {
			stmts := []string{
				`DELETE FROM emails_fts`,
				`INSERT INTO emails_fts(rowid, email_id, subject, from_text, to_text, cc_text, bcc_text, body_text)
				 SELECT rowid, id, subject, from_search, to_search, cc_search, bcc_search, body_text FROM emails WHERE deleted = 0`,
				`DELETE FROM contacts_fts`,
				`INSERT INTO contacts_fts(rowid, contact_id, name, emails_text, phones_text, org_text, card_text)
				 SELECT rowid, id, name, emails_text, phones_text, org_text, card_text FROM contacts WHERE deleted = 0`,
				`DELETE FROM calendar_events_fts`,
				`INSERT INTO calendar_events_fts(rowid, event_id, title, description, location, participants_text)
				 SELECT rowid, id, title, description, location, participants_text FROM calendar_events WHERE deleted = 0 AND recurrence_id IS NULL`,
			}
			for _, stmt := range stmts {
				if _, err := tx.Exec(stmt); err != nil {
					return fmt.Errorf("migrate jmap schema to v2: %w", err)
				}
			}
		}

		// Assign fallback Archive/Drafts/Sent mailbox to any active email with 0 exposed mailboxes.
		orphanRows, err := tx.Query(`
			SELECT e.id, e.is_draft, e.flags
			FROM emails e
			WHERE e.deleted = 0
			  AND NOT EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id)
		`)
		if err != nil {
			return fmt.Errorf("query orphan emails for v3 migration: %w", err)
		}
		type orphan struct {
			id      string
			isDraft int
			flags   int64
		}
		var orphans []orphan
		for orphanRows.Next() {
			var o orphan
			if err := orphanRows.Scan(&o.id, &o.isDraft, &o.flags); err != nil {
				_ = orphanRows.Close()
				return fmt.Errorf("scan orphan email: %w", err)
			}
			orphans = append(orphans, o)
		}
		_ = orphanRows.Close()

		touchedMboxes := make(map[string]struct{})
		for _, o := range orphans {
			fallback := fallbackMailboxForFlags(o.isDraft != 0, o.flags)
			if _, err := tx.Exec(`INSERT OR IGNORE INTO email_mailboxes(email_id, mailbox_id) VALUES(?, ?)`, o.id, fallback); err != nil {
				return fmt.Errorf("assign fallback mailbox to orphan email %s: %w", o.id, err)
			}
			if _, err := s.recordChangeTx(context.Background(), tx, "Email", o.id, "updated"); err != nil {
				return fmt.Errorf("record orphan email change: %w", err)
			}
			touchedMboxes[fallback] = struct{}{}
		}
		for mid := range touchedMboxes {
			if _, err := s.recordChangeTx(context.Background(), tx, "Mailbox", mid, "updated"); err != nil {
				return fmt.Errorf("record fallback mailbox change: %w", err)
			}
		}

		if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, schemaVersion); err != nil {
			return fmt.Errorf("update schema_version to v%s: %w", schemaVersion, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit jmap schema migration: %w", err)
		}
	}

	s.epoch = epoch
	return nil
}

// GetMeta reads a key from the meta table.
func (s *Store) GetMeta(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// SetMeta writes a key to the meta table.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	return err
}

// State returns the current JMAP state token for dataType.
func (s *Store) State(ctx context.Context, dataType string) (string, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, `SELECT seq FROM state_seq WHERE data_type = ?`, dataType).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return s.FormatState(0), nil
	}
	if err != nil {
		return "", err
	}
	return s.FormatState(seq), nil
}

// BumpState advances the state sequence for dataType without recording an object id
// (useful when Identity changes or full refreshes occur).
func (s *Store) BumpState(ctx context.Context, dataType, objectID, action string) (string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	seq, err := s.recordChangeTx(ctx, tx, dataType, objectID, action)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return s.FormatState(seq), nil
}

func (s *Store) recordChangeTx(ctx context.Context, tx *sql.Tx, dataType, objectID, action string) (int64, error) {
	var seq int64
	err := tx.QueryRowContext(ctx, `SELECT seq FROM state_seq WHERE data_type = ?`, dataType).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		seq = 0
	} else if err != nil {
		return 0, err
	}

	seq++
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO state_seq(data_type, seq) VALUES(?, ?) ON CONFLICT(data_type) DO UPDATE SET seq = excluded.seq`,
		dataType, seq,
	); err != nil {
		return 0, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO change_log(data_type, seq, object_id, action) VALUES(?, ?, ?, ?)`,
		dataType, seq, objectID, action,
	); err != nil {
		return 0, err
	}

	// Periodically prune very old log entries.
	if seq%1000 == 0 && seq > maxRetainedChanges {
		cutoff := seq - maxRetainedChanges
		_, _ = tx.ExecContext(ctx, `DELETE FROM change_log WHERE data_type = ? AND seq <= ?`, dataType, cutoff)
		_, _ = tx.ExecContext(ctx,
			`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			"min_seq:"+dataType, strconv.FormatInt(cutoff, 10),
		)
	}

	return seq, nil
}

// GetChanges implements RFC 8620 §5.2 /changes for any tracked JMAP dataType.
func (s *Store) GetChanges(ctx context.Context, dataType, sinceState string, maxChanges int) (ChangePage, error) {
	sinceSeq, ok := s.ParseState(sinceState)
	if !ok {
		return ChangePage{}, ErrCannotCalculateChanges
	}

	var curSeq int64
	err := s.db.QueryRowContext(ctx, `SELECT seq FROM state_seq WHERE data_type = ?`, dataType).Scan(&curSeq)
	if errors.Is(err, sql.ErrNoRows) {
		curSeq = 0
	} else if err != nil {
		return ChangePage{}, err
	}

	if sinceSeq > curSeq {
		return ChangePage{}, ErrCannotCalculateChanges
	}

	if minStr, found, err := s.GetMeta(ctx, "min_seq:"+dataType); err == nil && found {
		if minSeq, parseErr := strconv.ParseInt(minStr, 10, 64); parseErr == nil && sinceSeq < minSeq {
			return ChangePage{}, ErrCannotCalculateChanges
		}
	}

	if sinceSeq == curSeq {
		return ChangePage{
			OldState:  sinceState,
			NewState:  s.FormatState(curSeq),
			Created:   []string{},
			Updated:   []string{},
			Destroyed: []string{},
		}, nil
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, object_id, action FROM change_log WHERE data_type = ? AND seq > ? ORDER BY seq ASC`,
		dataType, sinceSeq,
	)
	if err != nil {
		return ChangePage{}, err
	}
	defer func() { _ = rows.Close() }()

	// Track per-object net state in order of first appearance.
	const (
		actNone = iota
		actCreated
		actUpdated
		actDestroyed
	)
	netState := make(map[string]int)
	var order []string

	lastSeq := sinceSeq
	hasMore := false

	for rows.Next() {
		var (
			seq    int64
			objID  string
			action string
		)
		if err := rows.Scan(&seq, &objID, &action); err != nil {
			return ChangePage{}, err
		}

		// Check if adding a new distinct object would exceed maxChanges.
		_, known := netState[objID]
		if maxChanges > 0 && !known && len(netState) >= maxChanges {
			hasMore = true
			break
		}

		if !known {
			order = append(order, objID)
		}

		prev := netState[objID]
		switch action {
		case "created":
			switch prev {
			case actDestroyed:
				netState[objID] = actUpdated
			case actNone:
				netState[objID] = actCreated
			}
		case "updated":
			switch prev {
			case actNone, actDestroyed:
				netState[objID] = actUpdated
			case actCreated:
				// created + updated stays created
			}
		case "destroyed":
			switch prev {
			case actCreated:
				// created then destroyed within the same window cancels out
				netState[objID] = actNone
			default:
				netState[objID] = actDestroyed
			}
		}
		lastSeq = seq
	}
	if err := rows.Err(); err != nil {
		return ChangePage{}, err
	}

	// Ensure state always advances if we hit maxChanges.
	if hasMore && lastSeq == sinceSeq {
		lastSeq = min(sinceSeq+1, curSeq)
	}
	if !hasMore {
		lastSeq = curSeq
	}

	created := make([]string, 0)
	updated := make([]string, 0)
	destroyed := make([]string, 0)
	for _, id := range order {
		switch netState[id] {
		case actCreated:
			created = append(created, id)
		case actUpdated:
			updated = append(updated, id)
		case actDestroyed:
			destroyed = append(destroyed, id)
		}
	}

	return ChangePage{
		OldState:       sinceState,
		NewState:       s.FormatState(lastSeq),
		HasMoreChanges: hasMore,
		Created:        created,
		Updated:        updated,
		Destroyed:      destroyed,
	}, nil
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS state_seq (
	data_type TEXT PRIMARY KEY,
	seq       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS change_log (
	data_type TEXT NOT NULL,
	seq       INTEGER NOT NULL,
	object_id TEXT NOT NULL,
	action    TEXT NOT NULL,
	PRIMARY KEY (data_type, seq)
);

CREATE TABLE IF NOT EXISTS mailboxes (
	id         TEXT PRIMARY KEY,
	parent_id  TEXT NOT NULL DEFAULT '',
	name       TEXT NOT NULL,
	role       TEXT NOT NULL DEFAULT '',
	label_type INTEGER NOT NULL,
	color      TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	deleted    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS emails (
	id                  TEXT PRIMARY KEY,
	blob_id             TEXT NOT NULL,
	thread_id           TEXT NOT NULL,
	address_id          TEXT NOT NULL,
	external_id         TEXT NOT NULL DEFAULT '',
	subject             TEXT NOT NULL DEFAULT '',
	sender_json         TEXT NOT NULL DEFAULT '',
	from_json           TEXT NOT NULL DEFAULT '[]',
	to_json             TEXT NOT NULL DEFAULT '[]',
	cc_json             TEXT NOT NULL DEFAULT '[]',
	bcc_json            TEXT NOT NULL DEFAULT '[]',
	reply_to_json       TEXT NOT NULL DEFAULT '[]',
	from_search         TEXT NOT NULL DEFAULT '',
	to_search           TEXT NOT NULL DEFAULT '',
	cc_search           TEXT NOT NULL DEFAULT '',
	bcc_search          TEXT NOT NULL DEFAULT '',
	flags               INTEGER NOT NULL DEFAULT 0,
	unread              INTEGER NOT NULL DEFAULT 0,
	starred             INTEGER NOT NULL DEFAULT 0,
	is_draft            INTEGER NOT NULL DEFAULT 0,
	is_replied          INTEGER NOT NULL DEFAULT 0,
	is_forwarded        INTEGER NOT NULL DEFAULT 0,
	received_at         INTEGER NOT NULL DEFAULT 0,
	sent_at             INTEGER NOT NULL DEFAULT 0,
	size                INTEGER NOT NULL DEFAULT 0,
	has_attachment      INTEGER NOT NULL DEFAULT 0,
	preview             TEXT NOT NULL DEFAULT '',
	in_reply_to_json    TEXT NOT NULL DEFAULT '[]',
	references_json     TEXT NOT NULL DEFAULT '[]',
	raw_headers         TEXT NOT NULL DEFAULT '',
	body_structure_json TEXT NOT NULL DEFAULT '',
	body_plain          TEXT NOT NULL DEFAULT '',
	body_html           TEXT NOT NULL DEFAULT '',
	body_text           TEXT NOT NULL DEFAULT '',
	body_hydrated       INTEGER NOT NULL DEFAULT 0,
	hydrate_error       TEXT NOT NULL DEFAULT '',
	deleted             INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_emails_received ON emails(deleted, received_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_emails_thread ON emails(deleted, thread_id, received_at ASC);
CREATE INDEX IF NOT EXISTS idx_emails_external_id ON emails(deleted, external_id);
CREATE INDEX IF NOT EXISTS idx_emails_unhydrated ON emails(deleted, body_hydrated, hydrate_error, received_at DESC);

CREATE TABLE IF NOT EXISTS email_mailboxes (
	email_id   TEXT NOT NULL,
	mailbox_id TEXT NOT NULL,
	PRIMARY KEY (email_id, mailbox_id)
);
CREATE INDEX IF NOT EXISTS idx_email_mailboxes_mbox ON email_mailboxes(mailbox_id, email_id);

CREATE TABLE IF NOT EXISTS email_keywords (
	email_id TEXT NOT NULL,
	keyword  TEXT NOT NULL,
	PRIMARY KEY (email_id, keyword)
);
CREATE INDEX IF NOT EXISTS idx_email_keywords_kw ON email_keywords(keyword, email_id);

CREATE TABLE IF NOT EXISTS email_thread_refs (
	msg_id    TEXT NOT NULL,
	thread_id TEXT NOT NULL,
	email_id  TEXT NOT NULL,
	PRIMARY KEY (msg_id, email_id)
);
CREATE INDEX IF NOT EXISTS idx_email_thread_refs_msgid ON email_thread_refs(msg_id);
CREATE INDEX IF NOT EXISTS idx_email_thread_refs_thread ON email_thread_refs(thread_id);
CREATE INDEX IF NOT EXISTS idx_email_thread_refs_email ON email_thread_refs(email_id);

CREATE VIRTUAL TABLE IF NOT EXISTS emails_fts USING fts5(
	email_id UNINDEXED,
	subject,
	from_text,
	to_text,
	cc_text,
	bcc_text,
	body_text,
	tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS email_submissions (
	id                   TEXT PRIMARY KEY,
	identity_id          TEXT NOT NULL,
	email_id             TEXT NOT NULL,
	thread_id            TEXT NOT NULL,
	envelope_json        TEXT NOT NULL DEFAULT '',
	send_at              INTEGER NOT NULL,
	undo_status          TEXT NOT NULL,
	delivery_status_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_submissions_email ON email_submissions(email_id);

CREATE TABLE IF NOT EXISTS contacts (
	id              TEXT PRIMARY KEY,
	uid             TEXT NOT NULL DEFAULT '',
	name            TEXT NOT NULL DEFAULT '',
	kind            TEXT NOT NULL DEFAULT 'individual',
	emails_text     TEXT NOT NULL DEFAULT '',
	phones_text     TEXT NOT NULL DEFAULT '',
	org_text        TEXT NOT NULL DEFAULT '',
	card_text       TEXT NOT NULL DEFAULT '',
	create_time     INTEGER NOT NULL DEFAULT 0,
	modify_time     INTEGER NOT NULL DEFAULT 0,
	size            INTEGER NOT NULL DEFAULT 0,
	hydrated        INTEGER NOT NULL DEFAULT 0,
	signed_verified INTEGER NOT NULL DEFAULT 1,
	card_json       TEXT NOT NULL DEFAULT '{}',
	signed_vcard    TEXT NOT NULL DEFAULT '',
	encrypted_vcard TEXT NOT NULL DEFAULT '',
	deleted         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_contacts_uid ON contacts(deleted, uid);
CREATE INDEX IF NOT EXISTS idx_contacts_name ON contacts(deleted, name COLLATE NOCASE, id);
CREATE INDEX IF NOT EXISTS idx_contacts_unhydrated ON contacts(deleted, hydrated, modify_time DESC);

CREATE TABLE IF NOT EXISTS contact_photos (
	blob_id    TEXT PRIMARY KEY,
	contact_id TEXT NOT NULL,
	media_type TEXT NOT NULL,
	data       BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_contact_photos_contact ON contact_photos(contact_id);

CREATE TABLE IF NOT EXISTS contact_groups (
	id   TEXT PRIMARY KEY,
	name TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS contacts_fts USING fts5(
	contact_id UNINDEXED,
	name,
	emails_text,
	phones_text,
	org_text,
	card_text,
	tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS calendars (
	id                         TEXT PRIMARY KEY,
	member_id                  TEXT NOT NULL DEFAULT '',
	address_id                 TEXT NOT NULL DEFAULT '',
	email                      TEXT NOT NULL DEFAULT '',
	name                       TEXT NOT NULL DEFAULT '',
	description                TEXT NOT NULL DEFAULT '',
	color                      TEXT NOT NULL DEFAULT '',
	cal_type                   INTEGER NOT NULL DEFAULT 0,
	flags                      INTEGER NOT NULL DEFAULT 0,
	permissions                INTEGER NOT NULL DEFAULT 0,
	display                    INTEGER NOT NULL DEFAULT 1,
	priority                   INTEGER NOT NULL DEFAULT 0,
	is_default                 INTEGER NOT NULL DEFAULT 0,
	time_zone                  TEXT NOT NULL DEFAULT '',
	default_alerts_timed_json  TEXT NOT NULL DEFAULT 'null',
	default_alerts_allday_json TEXT NOT NULL DEFAULT 'null',
	model_event_id             TEXT NOT NULL DEFAULT '',
	deleted                    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS calendar_events (
	id                  TEXT PRIMARY KEY,
	calendar_id         TEXT NOT NULL,
	uid                 TEXT NOT NULL DEFAULT '',
	shared_event_id     TEXT NOT NULL DEFAULT '',
	recurrence_id       INTEGER,
	recurrence_id_local TEXT NOT NULL DEFAULT '',
	is_organizer        INTEGER NOT NULL DEFAULT 0,
	permissions         INTEGER NOT NULL DEFAULT 0,
	start_time          INTEGER NOT NULL DEFAULT 0,
	end_time            INTEGER NOT NULL DEFAULT 0,
	full_day            INTEGER NOT NULL DEFAULT 0,
	is_recurring        INTEGER NOT NULL DEFAULT 0,
	modify_time         INTEGER NOT NULL DEFAULT 0,
	shared_key_packet   TEXT NOT NULL DEFAULT '',
	calendar_key_packet TEXT NOT NULL DEFAULT '',
	address_key_packet  TEXT NOT NULL DEFAULT '',
	title               TEXT NOT NULL DEFAULT '',
	description         TEXT NOT NULL DEFAULT '',
	location            TEXT NOT NULL DEFAULT '',
	participants_text   TEXT NOT NULL DEFAULT '',
	event_json          TEXT NOT NULL DEFAULT '{}',
	raw_vevent          TEXT NOT NULL DEFAULT '',
	deleted             INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cal_events_cal ON calendar_events(deleted, calendar_id, start_time);
CREATE INDEX IF NOT EXISTS idx_cal_events_uid ON calendar_events(deleted, calendar_id, uid);
CREATE INDEX IF NOT EXISTS idx_cal_events_time ON calendar_events(deleted, start_time, end_time);

CREATE VIRTUAL TABLE IF NOT EXISTS calendar_events_fts USING fts5(
	event_id UNINDEXED,
	title,
	description,
	location,
	participants_text,
	tokenize='unicode61'
);
`
