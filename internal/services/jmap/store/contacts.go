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
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ContactRecord is a locally indexed Proton contact represented as a JSContact 2.0 card.
type ContactRecord struct {
	ID             string
	UID            string
	Name           string
	Kind           string
	EmailsText     string
	PhonesText     string
	OrgText        string
	CardText       string
	CreateTime     int64
	ModifyTime     int64
	Size           int64
	Hydrated       bool
	SignedVerified bool
	CardJSON       string
	SignedVCard    string
	EncryptedVCard string
	Deleted        bool
}

// ContactPhoto stores a decoded contact photo served via JMAP blob download (c:<contactID>:<key>).
type ContactPhoto struct {
	BlobID    string
	ContactID string
	MediaType string
	Data      []byte
}

// ContactFilter represents an RFC 9610 ContactCard/query FilterOperator or FilterCondition.
type ContactFilter struct {
	Operator   string           `json:"operator,omitempty"`
	Conditions []*ContactFilter `json:"conditions,omitempty"`

	InAddressBook       string `json:"inAddressBook,omitempty"`
	UID                 string `json:"uid,omitempty"`
	HasMember           string `json:"hasMember,omitempty"`
	Kind                string `json:"kind,omitempty"`
	CreatedBefore       string `json:"createdBefore,omitempty"`
	CreatedAfter        string `json:"createdAfter,omitempty"`
	Text                string `json:"text,omitempty"`
	Name                string `json:"name,omitempty"`
	NameGiven           string `json:"name/given,omitempty"`
	NameSurname         string `json:"name/surname,omitempty"`
	Email               string `json:"email,omitempty"`
	Phone               string `json:"phone,omitempty"`
	Organization        string `json:"organization,omitempty"`
	AddressBookIDsCount *int   `json:"-"`
}

// SetContactGroups replaces the cached Proton ContactGroup label ID -> name map.
func (s *Store) SetContactGroups(ctx context.Context, groups map[string]string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM contact_groups`); err != nil {
		return err
	}
	for id, name := range groups {
		if _, err := tx.ExecContext(ctx, `INSERT INTO contact_groups(id, name) VALUES(?, ?)`, id, name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpsertContactGroup updates or inserts a single Proton contact group label.
func (s *Store) UpsertContactGroup(ctx context.Context, id, name string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO contact_groups(id, name) VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name`,
		id, name,
	)
	return err
}

// DeleteContactGroup removes a Proton contact group label.
func (s *Store) DeleteContactGroup(ctx context.Context, id string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx, `DELETE FROM contact_groups WHERE id = ?`, id)
	return err
}

// GetContactGroups returns the cached Proton ContactGroup label ID -> name map.
func (s *Store) GetContactGroups(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name FROM contact_groups`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	res := make(map[string]string)
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		res[id] = name
	}
	return res, rows.Err()
}

// UpsertContactMetadata inserts or updates contact metadata from GET /contacts/v4.
// If the contact is already hydrated with matching modify_time and size, its decrypted
// card_json and hydrated flag are preserved untouched.
func (s *Store) UpsertContactMetadata(ctx context.Context, rec ContactRecord) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		prevMod      int64
		prevSize     int64
		prevHydrated int
		prevDeleted  int
		prevName     string
		prevUID      string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT modify_time, size, hydrated, deleted, name, uid FROM contacts WHERE id = ?`,
		rec.ID,
	).Scan(&prevMod, &prevSize, &prevHydrated, &prevDeleted, &prevName, &prevUID)

	exists := !errors.Is(err, sql.ErrNoRows)
	if err != nil && exists {
		return false, "", err
	}

	if exists && prevDeleted == 0 && prevHydrated == 1 && prevMod == rec.ModifyTime && prevSize == rec.Size && prevName == rec.Name && prevUID == rec.UID {
		return false, "", nil
	}

	kind := rec.Kind
	if kind == "" {
		kind = "individual"
	}

	if !exists {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO contacts(
				id, uid, name, kind, emails_text, phones_text, org_text, card_text,
				create_time, modify_time, size, hydrated, card_json, signed_vcard, encrypted_vcard, deleted
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '', '', 0)`,
			rec.ID, rec.UID, rec.Name, kind, rec.EmailsText, rec.PhonesText, rec.OrgText, rec.CardText,
			rec.CreateTime, rec.ModifyTime, rec.Size, rec.CardJSON,
		); err != nil {
			return false, "", err
		}
		if err := s.upsertContactFTSTx(ctx, tx, rec); err != nil {
			return false, "", err
		}
		seq, err := s.recordChangeTx(ctx, tx, "ContactCard", rec.ID, "created")
		if err != nil {
			return false, "", err
		}
		if err := tx.Commit(); err != nil {
			return false, "", err
		}
		return true, s.FormatState(seq), nil
	}

	// Contact was modified, unhydrated, or restored from deleted state.
	if _, err := tx.ExecContext(ctx, `
		UPDATE contacts SET
			uid = ?, name = ?, kind = ?, emails_text = ?,
			create_time = ?, modify_time = ?, size = ?, hydrated = 0,
			card_json = CASE WHEN card_json = '{}' OR ? != 0 THEN ? ELSE card_json END,
			deleted = 0
		WHERE id = ?`,
		rec.UID, rec.Name, kind, rec.EmailsText,
		rec.CreateTime, rec.ModifyTime, rec.Size,
		prevDeleted, rec.CardJSON,
		rec.ID,
	); err != nil {
		return false, "", err
	}
	if err := s.upsertContactFTSTx(ctx, tx, rec); err != nil {
		return false, "", err
	}

	action := "updated"
	if prevDeleted != 0 {
		action = "created"
	}
	seq, err := s.recordChangeTx(ctx, tx, "ContactCard", rec.ID, action)
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// UpsertContactFull stores a fully hydrated ContactCard, its preserved raw Proton vCards,
// FTS5 index row, and extracted photo blobs.
func (s *Store) UpsertContactFull(ctx context.Context, rec ContactRecord, photos []ContactPhoto) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		prevJSON     string
		prevDeleted  int
		prevHydrated int
	)
	err = tx.QueryRowContext(ctx,
		`SELECT card_json, deleted, hydrated FROM contacts WHERE id = ?`,
		rec.ID,
	).Scan(&prevJSON, &prevDeleted, &prevHydrated)

	exists := !errors.Is(err, sql.ErrNoRows)
	if err != nil && exists {
		return false, "", err
	}

	kind := rec.Kind
	if kind == "" {
		kind = "individual"
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO contacts(
			id, uid, name, kind, emails_text, phones_text, org_text, card_text,
			create_time, modify_time, size, hydrated, signed_verified, card_json, signed_vcard, encrypted_vcard, deleted
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			uid = excluded.uid,
			name = excluded.name,
			kind = excluded.kind,
			emails_text = excluded.emails_text,
			phones_text = excluded.phones_text,
			org_text = excluded.org_text,
			card_text = excluded.card_text,
			create_time = excluded.create_time,
			modify_time = excluded.modify_time,
			size = excluded.size,
			hydrated = 1,
			signed_verified = excluded.signed_verified,
			card_json = excluded.card_json,
			signed_vcard = excluded.signed_vcard,
			encrypted_vcard = excluded.encrypted_vcard,
			deleted = 0`,
		rec.ID, rec.UID, rec.Name, kind, rec.EmailsText, rec.PhonesText, rec.OrgText, rec.CardText,
		rec.CreateTime, rec.ModifyTime, rec.Size, boolToInt(rec.SignedVerified), rec.CardJSON, rec.SignedVCard, rec.EncryptedVCard,
	); err != nil {
		return false, "", err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM contact_photos WHERE contact_id = ?`, rec.ID); err != nil {
		return false, "", err
	}
	for _, p := range photos {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO contact_photos(blob_id, contact_id, media_type, data) VALUES(?, ?, ?, ?)`,
			p.BlobID, rec.ID, p.MediaType, p.Data,
		); err != nil {
			return false, "", err
		}
	}

	if err := s.upsertContactFTSTx(ctx, tx, rec); err != nil {
		return false, "", err
	}

	// Only emit a JMAP state change if this is a brand-new contact, was restored,
	// transitioned from metadata stub to hydrated, or its JSContact JSON actually changed.
	if exists && prevDeleted == 0 && prevHydrated == 1 && prevJSON == rec.CardJSON {
		if err := tx.Commit(); err != nil {
			return false, "", err
		}
		return false, "", nil
	}

	action := "updated"
	if !exists || prevDeleted != 0 {
		action = "created"
	}
	seq, err := s.recordChangeTx(ctx, tx, "ContactCard", rec.ID, action)
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// SoftDeleteContact marks a contact deleted, clears its FTS and photo rows, and records a JMAP destroy change.
func (s *Store) SoftDeleteContact(ctx context.Context, id string) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var rowID int64
	err = tx.QueryRowContext(ctx, `SELECT rowid FROM contacts WHERE id = ? AND deleted = 0`, id).Scan(&rowID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE contacts SET deleted = 1 WHERE id = ?`, id); err != nil {
		return false, "", err
	}

	_, _ = tx.ExecContext(ctx, `DELETE FROM contacts_fts WHERE rowid = ?`, rowID)
	_, _ = tx.ExecContext(ctx, `DELETE FROM contact_photos WHERE contact_id = ?`, id)

	seq, err := s.recordChangeTx(ctx, tx, "ContactCard", id, "destroyed")
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// ReconcileContactIDs soft-deletes any local contacts that are no longer in liveIDs.
func (s *Store) ReconcileContactIDs(ctx context.Context, liveIDs map[string]struct{}) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT rowid, id FROM contacts WHERE deleted = 0`)
	if err != nil {
		return false, "", err
	}
	type delEntry struct {
		rowID int64
		id    string
	}
	var toDelete []delEntry
	for rows.Next() {
		var e delEntry
		if err := rows.Scan(&e.rowID, &e.id); err != nil {
			_ = rows.Close()
			return false, "", err
		}
		if _, ok := liveIDs[e.id]; !ok {
			toDelete = append(toDelete, e)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return false, "", err
	}

	if len(toDelete) == 0 {
		return false, "", nil
	}

	var lastSeq int64
	for _, e := range toDelete {
		if _, err := tx.ExecContext(ctx, `UPDATE contacts SET deleted = 1 WHERE id = ?`, e.id); err != nil {
			return false, "", err
		}
		_, _ = tx.ExecContext(ctx, `DELETE FROM contacts_fts WHERE rowid = ?`, e.rowID)
		_, _ = tx.ExecContext(ctx, `DELETE FROM contact_photos WHERE contact_id = ?`, e.id)
		seq, err := s.recordChangeTx(ctx, tx, "ContactCard", e.id, "destroyed")
		if err != nil {
			return false, "", err
		}
		lastSeq = seq
	}

	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(lastSeq), nil
}

// ListUnhydratedContacts returns up to limit contact IDs whose full Proton vCards haven't been hydrated yet.
func (s *Store) ListUnhydratedContacts(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 32
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id FROM contacts WHERE deleted = 0 AND hydrated = 0 ORDER BY modify_time DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// GetContacts retrieves contacts by ID (or all active contacts when ids == nil).
func (s *Store) GetContacts(ctx context.Context, ids []string) ([]ContactRecord, []string, string, error) {
	state, err := s.State(ctx, "ContactCard")
	if err != nil {
		return nil, nil, "", err
	}

	if ids != nil && len(ids) == 0 {
		return []ContactRecord{}, []string{}, state, nil
	}

	const cols = `id, uid, name, kind, emails_text, phones_text, org_text, card_text,
		create_time, modify_time, size, hydrated, signed_verified, card_json, signed_vcard, encrypted_vcard`

	if ids == nil {
		rows, err := s.db.QueryContext(ctx,
			`SELECT `+cols+` FROM contacts WHERE deleted = 0 ORDER BY name COLLATE NOCASE ASC, id ASC`,
		)
		if err != nil {
			return nil, nil, "", err
		}
		defer func() { _ = rows.Close() }()

		list, err := scanContactRows(rows)
		return list, []string{}, state, err
	}

	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cols+` FROM contacts WHERE deleted = 0 AND id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	foundList, err := scanContactRows(rows)
	if err != nil {
		return nil, nil, "", err
	}

	byID := make(map[string]ContactRecord, len(foundList))
	for _, c := range foundList {
		byID[c.ID] = c
	}

	out := make([]ContactRecord, 0, len(foundList))
	notFound := make([]string, 0)
	for _, id := range ids {
		if c, ok := byID[id]; ok {
			out = append(out, c)
		} else {
			notFound = append(notFound, id)
		}
	}
	return out, notFound, state, nil
}

// GetContact retrieves a single active contact by ID.
func (s *Store) GetContact(ctx context.Context, id string) (ContactRecord, bool, error) {
	list, _, _, err := s.GetContacts(ctx, []string{id})
	if err != nil {
		return ContactRecord{}, false, err
	}
	if len(list) == 0 {
		return ContactRecord{}, false, nil
	}
	return list[0], true, nil
}

// HasContactWithUID reports whether an active contact (other than excludeID) already uses uid.
func (s *Store) HasContactWithUID(ctx context.Context, uid, excludeID string) (bool, error) {
	if uid == "" {
		return false, nil
	}
	var existingID string
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM contacts WHERE deleted = 0 AND uid = ? AND id != ? LIMIT 1`,
		uid, excludeID,
	).Scan(&existingID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// GetContactPhoto loads a stored contact photo blob by blobId (c:<contactID>:<key>).
func (s *Store) GetContactPhoto(ctx context.Context, blobID string) ([]byte, string, bool, error) {
	var (
		mediaType string
		data      []byte
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT media_type, data FROM contact_photos WHERE blob_id = ?`,
		blobID,
	).Scan(&mediaType, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	return data, mediaType, true, nil
}

// QueryContacts evaluates RFC 9610 ContactCard/query filtering, sorting, and pagination.
func (s *Store) QueryContacts(
	ctx context.Context,
	filter *ContactFilter,
	sort []Comparator,
	position int,
	limit *int,
	calculateTotal bool,
) (QueryResult, error) {
	state, err := s.State(ctx, "ContactCard")
	if err != nil {
		return QueryResult{}, err
	}

	var args []any
	where := "c.deleted = 0"
	if filter != nil {
		clause, fArgs, err := compileContactFilter(filter)
		if err != nil {
			return QueryResult{}, err
		}
		if clause != "" {
			where += " AND (" + clause + ")"
			args = append(args, fArgs...)
		}
	}

	var total int
	if calculateTotal || position < 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM contacts c WHERE `+where, args...).Scan(&total); err != nil {
			return QueryResult{}, err
		}
	}

	pos := position
	if pos < 0 {
		pos = max(total+pos, 0)
	}

	orderBy := compileContactSort(sort)
	q := `SELECT c.id FROM contacts c WHERE ` + where + ` ORDER BY ` + orderBy
	qArgs := append([]any{}, args...)
	if limit != nil {
		lim := max(*limit, 0)
		q += ` LIMIT ? OFFSET ?`
		qArgs = append(qArgs, lim, pos)
	} else if pos > 0 {
		q += ` LIMIT -1 OFFSET ?`
		qArgs = append(qArgs, pos)
	}

	rows, err := s.db.QueryContext(ctx, q, qArgs...)
	if err != nil {
		return QueryResult{}, err
	}
	defer func() { _ = rows.Close() }()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return QueryResult{}, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, err
	}

	res := QueryResult{
		QueryState: state,
		Position:   pos,
		IDs:        ids,
	}
	if calculateTotal {
		res.Total = new(total)
	}
	return res, nil
}

func compileContactFilter(f *ContactFilter) (string, []any, error) {
	if f == nil {
		return "", nil, nil
	}

	if f.Operator != "" {
		op := strings.ToUpper(f.Operator)
		switch op {
		case "AND", "OR":
			if len(f.Conditions) == 0 {
				if op == "AND" {
					return "1=1", nil, nil
				}
				return "1=0", nil, nil
			}
			var parts []string
			var args []any
			for _, child := range f.Conditions {
				c, a, err := compileContactFilter(child)
				if err != nil {
					return "", nil, err
				}
				if c != "" {
					parts = append(parts, "("+c+")")
					args = append(args, a...)
				}
			}
			if len(parts) == 0 {
				return "1=1", nil, nil
			}
			return strings.Join(parts, " "+op+" "), args, nil

		case "NOT":
			var parts []string
			var args []any
			for _, child := range f.Conditions {
				c, a, err := compileContactFilter(child)
				if err != nil {
					return "", nil, err
				}
				if c != "" {
					parts = append(parts, "("+c+")")
					args = append(args, a...)
				}
			}
			if len(parts) == 0 {
				return "1=0", nil, nil
			}
			return "NOT (" + strings.Join(parts, " AND ") + ")", args, nil

		default:
			return "", nil, fmt.Errorf("unsupported filter operator %q", f.Operator)
		}
	}

	var parts []string
	var args []any

	if f.InAddressBook != "" {
		if f.InAddressBook == "default" {
			parts = append(parts, "1=1")
		} else {
			parts = append(parts, "1=0")
		}
	}
	if f.UID != "" {
		parts = append(parts, "c.uid = ?")
		args = append(args, f.UID)
	}
	if f.Kind != "" {
		parts = append(parts, "LOWER(c.kind) = LOWER(?)")
		args = append(args, f.Kind)
	}
	if f.HasMember != "" {
		parts = append(parts, "c.card_json LIKE ?")
		args = append(args, `%"`+escapeLike(f.HasMember)+`":true%`)
	}
	if f.Name != "" {
		parts = append(parts, "LOWER(c.name) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Name)+"%")
	}
	if f.NameGiven != "" {
		parts = append(parts, "LOWER(c.name) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.NameGiven)+"%")
	}
	if f.NameSurname != "" {
		parts = append(parts, "LOWER(c.name) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.NameSurname)+"%")
	}
	if f.Email != "" {
		parts = append(parts, "LOWER(c.emails_text) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Email)+"%")
	}
	if f.Phone != "" {
		parts = append(parts, "LOWER(c.phones_text) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Phone)+"%")
	}
	if f.Organization != "" {
		parts = append(parts, "LOWER(c.org_text) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Organization)+"%")
	}
	if f.Text != "" {
		if ftsQuery := buildFTSQuery("", f.Text); ftsQuery != "" {
			parts = append(parts, "c.id IN (SELECT contact_id FROM contacts_fts WHERE contacts_fts MATCH ?)")
			args = append(args, ftsQuery)
		} else {
			like := "%" + escapeLike(f.Text) + "%"
			parts = append(parts, "(LOWER(c.name) LIKE LOWER(?) ESCAPE '\\' OR LOWER(c.emails_text) LIKE LOWER(?) ESCAPE '\\' OR LOWER(c.card_text) LIKE LOWER(?) ESCAPE '\\')")
			args = append(args, like, like, like)
		}
	}

	if len(parts) == 0 {
		return "1=1", nil, nil
	}
	return strings.Join(parts, " AND "), args, nil
}

func compileContactSort(sort []Comparator) string {
	if len(sort) == 0 {
		return "c.name COLLATE NOCASE ASC, c.id ASC"
	}
	var parts []string
	for _, s := range sort {
		dir := "ASC"
		if !s.IsAscending {
			dir = "DESC"
		}
		switch s.Property {
		case "name", "name/full", "name/given", "name/surname":
			parts = append(parts, "c.name COLLATE NOCASE "+dir)
		case "uid":
			parts = append(parts, "c.uid "+dir)
		case "created":
			parts = append(parts, "c.create_time "+dir)
		case "updated":
			parts = append(parts, "c.modify_time "+dir)
		default:
			parts = append(parts, "c.name COLLATE NOCASE "+dir)
		}
	}
	parts = append(parts, "c.id ASC")
	return strings.Join(parts, ", ")
}

func (s *Store) upsertContactFTSTx(ctx context.Context, tx *sql.Tx, rec ContactRecord) error {
	var rowID int64
	if err := tx.QueryRowContext(ctx, `SELECT rowid FROM contacts WHERE id = ?`, rec.ID).Scan(&rowID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM contacts_fts WHERE rowid = ?`, rowID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO contacts_fts(rowid, contact_id, name, emails_text, phones_text, org_text, card_text) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		rowID, rec.ID, rec.Name, rec.EmailsText, rec.PhonesText, rec.OrgText, rec.CardText,
	)
	return err
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func scanContactRows(rows *sql.Rows) ([]ContactRecord, error) {
	res := make([]ContactRecord, 0)
	for rows.Next() {
		var (
			c        ContactRecord
			hydrated int
			verified int
		)
		if err := rows.Scan(
			&c.ID, &c.UID, &c.Name, &c.Kind,
			&c.EmailsText, &c.PhonesText, &c.OrgText, &c.CardText,
			&c.CreateTime, &c.ModifyTime, &c.Size, &hydrated, &verified,
			&c.CardJSON, &c.SignedVCard, &c.EncryptedVCard,
		); err != nil {
			return nil, err
		}
		c.Hydrated = hydrated != 0
		c.SignedVerified = verified != 0
		res = append(res, c)
	}
	return res, rows.Err()
}
