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
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/mail"
	"slices"
	"strconv"
	"strings"

	"github.com/ProtonMail/go-proton-api"
)

// MailboxRecord holds a JMAP Mailbox row plus computed counts.
type MailboxRecord struct {
	ID            string
	ParentID      string
	Name          string
	Role          string
	LabelType     proton.LabelType
	Color         string
	SortOrder     int
	TotalEmails   int
	UnreadEmails  int
	TotalThreads  int
	UnreadThreads int
}

// EmailAddress is a JMAP EmailAddress JSON object.
type EmailAddress struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// EmailRecord holds the persisted metadata + optional hydrated body data for an Email.
type EmailRecord struct {
	ID             string
	BlobID         string
	ThreadID       string
	AddressID      string
	ExternalID     string
	Subject        string
	Sender         []EmailAddress
	From           []EmailAddress
	To             []EmailAddress
	CC             []EmailAddress
	BCC            []EmailAddress
	ReplyTo        []EmailAddress
	Flags          int64
	Unread         bool
	Starred        bool
	IsDraft        bool
	IsReplied      bool
	IsForwarded    bool
	ReceivedAt     int64
	SentAt         int64
	Size           int64
	HasAttachment  bool
	Preview        string
	InReplyTo      []string
	References     []string
	RawHeaders     string
	BodyStructure  json.RawMessage
	BodyPlain      string
	BodyHTML       string
	BodyText       string
	BodyHydrated   bool
	HydrateError   string
	MailboxIDs     []string
	CustomKeywords []string
}

// HydratedBody carries parsed body & header data written after decrypting a Proton Message.
type HydratedBody struct {
	ExternalID    string
	SentAt        int64
	Preview       string
	InReplyTo     []string
	References    []string
	RawHeaders    string
	BodyStructure json.RawMessage
	BodyPlain     string
	BodyHTML      string
	BodyText      string
	HasAttachment bool
}

// ThreadRecord is a JMAP Thread object.
type ThreadRecord struct {
	ID       string
	EmailIDs []string
}

// EmailSubmissionRecord is a JMAP EmailSubmission object.
type EmailSubmissionRecord struct {
	ID             string
	IdentityID     string
	EmailID        string
	ThreadID       string
	EnvelopeJSON   string
	SendAt         int64
	UndoStatus     string
	DeliveryStatus string
}

// SystemLabelRole maps Proton system label IDs to RFC 8621 Mailbox roles and sort orders.
// Virtual labels (AllMail=5, AllSent=2, AllDrafts=1, Starred=10, Outbox=9) return ok=false.
func SystemLabelRole(labelID string) (role string, name string, sortOrder int, ok bool) {
	switch labelID {
	case proton.InboxLabel:
		return "inbox", "Inbox", 1, true
	case proton.DraftsLabel:
		return "drafts", "Drafts", 2, true
	case proton.SentLabel:
		return "sent", "Sent", 3, true
	case proton.ArchiveLabel:
		return "archive", "Archive", 4, true
	case proton.SpamLabel:
		return "junk", "Spam", 5, true
	case proton.TrashLabel:
		return "trash", "Trash", 6, true
	case proton.AllScheduledLabel:
		return "scheduled", "Scheduled", 7, true
	default:
		return "", "", 0, false
	}
}

// IsExposedMailboxLabel reports whether a Proton Label should be exposed as a JMAP Mailbox.
func IsExposedMailboxLabel(l proton.Label) bool {
	switch l.Type {
	case proton.LabelTypeSystem:
		_, _, _, ok := SystemLabelRole(l.ID)
		return ok
	case proton.LabelTypeFolder, proton.LabelTypeLabel:
		return true
	default:
		return false
	}
}

// MailboxFromLabel converts a Proton Label to a MailboxRecord.
func MailboxFromLabel(l proton.Label) (MailboxRecord, bool) {
	if !IsExposedMailboxLabel(l) {
		return MailboxRecord{}, false
	}
	rec := MailboxRecord{
		ID:        l.ID,
		ParentID:  l.ParentID,
		Name:      l.Name,
		LabelType: l.Type,
		Color:     l.Color,
		SortOrder: 100,
	}
	if l.Type == proton.LabelTypeSystem {
		role, sysName, order, ok := SystemLabelRole(l.ID)
		if !ok {
			return MailboxRecord{}, false
		}
		rec.Role = role
		rec.Name = sysName
		rec.ParentID = ""
		rec.SortOrder = order
	} else if l.Type == proton.LabelTypeLabel {
		rec.SortOrder = 200
	}
	return rec, true
}

// SyncMailboxes reconciles the full label list into the mailboxes table and returns changed DataType -> state map.
func (s *Store) SyncMailboxes(ctx context.Context, labels []proton.Label) (changedTypes map[string]string, err error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	existing := make(map[string]MailboxRecord)
	rows, err := tx.QueryContext(ctx, `SELECT id, parent_id, name, role, label_type, color, sort_order FROM mailboxes WHERE deleted = 0`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r MailboxRecord
		if err := rows.Scan(&r.ID, &r.ParentID, &r.Name, &r.Role, &r.LabelType, &r.Color, &r.SortOrder); err != nil {
			_ = rows.Close()
			return nil, err
		}
		existing[r.ID] = r
	}
	_ = rows.Close()

	seen := make(map[string]struct{}, len(labels))
	changedTypes = make(map[string]string)

	for _, l := range labels {
		rec, ok := MailboxFromLabel(l)
		if !ok {
			continue
		}
		seen[rec.ID] = struct{}{}

		prev, exists := existing[rec.ID]
		if !exists {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO mailboxes(id, parent_id, name, role, label_type, color, sort_order, deleted)
				 VALUES(?, ?, ?, ?, ?, ?, ?, 0)
				 ON CONFLICT(id) DO UPDATE SET parent_id=excluded.parent_id, name=excluded.name, role=excluded.role,
				 label_type=excluded.label_type, color=excluded.color, sort_order=excluded.sort_order, deleted=0`,
				rec.ID, rec.ParentID, rec.Name, rec.Role, rec.LabelType, rec.Color, rec.SortOrder,
			); err != nil {
				return nil, err
			}
			seq, err := s.recordChangeTx(ctx, tx, "Mailbox", rec.ID, "created")
			if err != nil {
				return nil, err
			}
			changedTypes["Mailbox"] = s.FormatState(seq)
		} else if prev.ParentID != rec.ParentID || prev.Name != rec.Name || prev.Role != rec.Role ||
			prev.LabelType != rec.LabelType || prev.Color != rec.Color || prev.SortOrder != rec.SortOrder {
			if _, err := tx.ExecContext(ctx,
				`UPDATE mailboxes SET parent_id=?, name=?, role=?, label_type=?, color=?, sort_order=?, deleted=0 WHERE id=?`,
				rec.ParentID, rec.Name, rec.Role, rec.LabelType, rec.Color, rec.SortOrder, rec.ID,
			); err != nil {
				return nil, err
			}
			seq, err := s.recordChangeTx(ctx, tx, "Mailbox", rec.ID, "updated")
			if err != nil {
				return nil, err
			}
			changedTypes["Mailbox"] = s.FormatState(seq)
		}
	}

	for id := range existing {
		if _, ok := seen[id]; ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mailboxes SET deleted = 1 WHERE id = ?`, id); err != nil {
			return nil, err
		}
		emailSeq, err := s.removeMailboxEmailsTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if emailSeq > 0 {
			changedTypes["Email"] = s.FormatState(emailSeq)
		}
		seq, err := s.recordChangeTx(ctx, tx, "Mailbox", id, "destroyed")
		if err != nil {
			return nil, err
		}
		changedTypes["Mailbox"] = s.FormatState(seq)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return changedTypes, nil
}

// UpsertMailbox creates or updates a single mailbox from a Proton label.
func (s *Store) UpsertMailbox(ctx context.Context, l proton.Label) (bool, string, error) {
	rec, ok := MailboxFromLabel(l)
	if !ok {
		st, err := s.State(ctx, "Mailbox")
		return false, st, err
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var deleted int
	err = tx.QueryRowContext(ctx, `SELECT deleted FROM mailboxes WHERE id = ?`, rec.ID).Scan(&deleted)
	action := "updated"
	if errors.Is(err, sql.ErrNoRows) || deleted == 1 {
		action = "created"
	} else if err != nil {
		return false, "", err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO mailboxes(id, parent_id, name, role, label_type, color, sort_order, deleted)
		 VALUES(?, ?, ?, ?, ?, ?, ?, 0)
		 ON CONFLICT(id) DO UPDATE SET parent_id=excluded.parent_id, name=excluded.name, role=excluded.role,
		 label_type=excluded.label_type, color=excluded.color, sort_order=excluded.sort_order, deleted=0`,
		rec.ID, rec.ParentID, rec.Name, rec.Role, rec.LabelType, rec.Color, rec.SortOrder,
	); err != nil {
		return false, "", err
	}

	seq, err := s.recordChangeTx(ctx, tx, "Mailbox", rec.ID, action)
	if err != nil {
		return false, "", err
	}

	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// DeleteMailbox marks a mailbox deleted, removes email memberships, and advances Email state
// for every surviving email whose mailboxIds changed.
func (s *Store) DeleteMailbox(ctx context.Context, id string) (map[string]string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE mailboxes SET deleted = 1 WHERE id = ? AND deleted = 0`, id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		_ = tx.Rollback()
		return nil, nil
	}

	changedTypes := make(map[string]string)
	emailSeq, err := s.removeMailboxEmailsTx(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if emailSeq > 0 {
		changedTypes["Email"] = s.FormatState(emailSeq)
	}

	seq, err := s.recordChangeTx(ctx, tx, "Mailbox", id, "destroyed")
	if err != nil {
		return nil, err
	}
	changedTypes["Mailbox"] = s.FormatState(seq)

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changedTypes, nil
}

func (s *Store) removeMailboxEmailsTx(ctx context.Context, tx *sql.Tx, mailboxID string) (int64, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT em.email_id, e.is_draft, e.flags FROM email_mailboxes em JOIN emails e ON e.id = em.email_id WHERE em.mailbox_id = ? AND e.deleted = 0`,
		mailboxID,
	)
	if err != nil {
		return 0, err
	}
	type affectedEmail struct {
		id      string
		isDraft int
		flags   int64
	}
	var affected []affectedEmail
	for rows.Next() {
		var a affectedEmail
		if err := rows.Scan(&a.id, &a.isDraft, &a.flags); err != nil {
			_ = rows.Close()
			return 0, err
		}
		affected = append(affected, a)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM email_mailboxes WHERE mailbox_id = ?`, mailboxID); err != nil {
		return 0, err
	}

	var lastEmailSeq int64
	for _, a := range affected {
		// RFC 8621 §4.1.1: every Email must belong to at least one Mailbox.
		var remaining int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM email_mailboxes WHERE email_id = ?`, a.id).Scan(&remaining); err != nil {
			return 0, err
		}
		if remaining == 0 {
			fallback := fallbackMailboxForFlags(a.isDraft != 0, a.flags)
			if fallback != mailboxID {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO email_mailboxes(email_id, mailbox_id) VALUES(?, ?)`, a.id, fallback); err != nil {
					return 0, err
				}
			}
		}

		seq, err := s.recordChangeTx(ctx, tx, "Email", a.id, "updated")
		if err != nil {
			return 0, err
		}
		lastEmailSeq = seq
	}
	return lastEmailSeq, nil
}

// GetMailboxes returns mailboxes (all non-deleted when ids is nil) with live counts.
func (s *Store) GetMailboxes(ctx context.Context, ids []string, includeCounts bool) ([]MailboxRecord, []string, string, error) {
	st, err := s.State(ctx, "Mailbox")
	if err != nil {
		return nil, nil, "", err
	}

	var rows *sql.Rows
	if ids == nil {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, parent_id, name, role, label_type, color, sort_order
			 FROM mailboxes WHERE deleted = 0 ORDER BY sort_order ASC, name COLLATE NOCASE ASC, id ASC`,
		)
	} else if len(ids) == 0 {
		return []MailboxRecord{}, []string{}, st, nil
	} else {
		placeholders := strings.Repeat("?,", len(ids))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, parent_id, name, role, label_type, color, sort_order
			 FROM mailboxes WHERE deleted = 0 AND id IN (`+placeholders+`)`,
			args...,
		)
	}
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	byID := make(map[string]MailboxRecord)
	var ordered []MailboxRecord
	for rows.Next() {
		var r MailboxRecord
		if err := rows.Scan(&r.ID, &r.ParentID, &r.Name, &r.Role, &r.LabelType, &r.Color, &r.SortOrder); err != nil {
			return nil, nil, "", err
		}
		byID[r.ID] = r
		ordered = append(ordered, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, "", err
	}

	if includeCounts && len(ordered) > 0 {
		counts, err := s.mailboxCounts(ctx)
		if err != nil {
			return nil, nil, "", err
		}
		for i := range ordered {
			if c, ok := counts[ordered[i].ID]; ok {
				ordered[i].TotalEmails = c.totalEmails
				ordered[i].UnreadEmails = c.unreadEmails
				ordered[i].TotalThreads = c.totalThreads
				ordered[i].UnreadThreads = c.unreadThreads
				byID[ordered[i].ID] = ordered[i]
			}
		}
	}

	if ids == nil {
		return ordered, []string{}, st, nil
	}

	list := make([]MailboxRecord, 0, len(ids))
	notFound := make([]string, 0)
	for _, id := range ids {
		if r, ok := byID[id]; ok {
			list = append(list, r)
		} else {
			notFound = append(notFound, id)
		}
	}
	return list, notFound, st, nil
}

type mboxCount struct {
	totalEmails   int
	unreadEmails  int
	totalThreads  int
	unreadThreads int
}

func (s *Store) mailboxCounts(ctx context.Context) (map[string]mboxCount, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT em.mailbox_id,
		       COUNT(*) AS total_emails,
		       COALESCE(SUM(CASE WHEN e.unread = 1 THEN 1 ELSE 0 END), 0) AS unread_emails,
		       COUNT(DISTINCT e.thread_id) AS total_threads,
		       COUNT(DISTINCT CASE WHEN e.unread = 1 THEN e.thread_id END) AS unread_threads
		FROM email_mailboxes em
		JOIN emails e ON e.id = em.email_id
		WHERE e.deleted = 0
		GROUP BY em.mailbox_id
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	res := make(map[string]mboxCount)
	for rows.Next() {
		var (
			id string
			c  mboxCount
		)
		if err := rows.Scan(&id, &c.totalEmails, &c.unreadEmails, &c.totalThreads, &c.unreadThreads); err != nil {
			return nil, err
		}
		res[id] = c
	}
	return res, rows.Err()
}

// GetMailboxIDSet returns the set of all currently active mailbox IDs.
func (s *Store) GetMailboxIDSet(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM mailboxes WHERE deleted = 0`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	set := make(map[string]struct{})
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		set[id] = struct{}{}
	}
	return set, rows.Err()
}

func fallbackMailboxForFlags(isDraft bool, flags int64) string {
	if isDraft {
		return proton.DraftsLabel
	}
	if proton.MessageFlag(flags)&proton.MessageFlagSent != 0 {
		return proton.SentLabel
	}
	return proton.ArchiveLabel
}

// EmailFromProtonMetadata builds an EmailRecord from Proton's MessageMetadata.
func EmailFromProtonMetadata(m proton.MessageMetadata, conversationID string, exposedMailboxes map[string]struct{}) EmailRecord {
	threadID := conversationID
	if threadID == "" {
		threadID = m.ID
	}

	var sender []EmailAddress
	if m.Sender != nil {
		sender = []EmailAddress{{Name: m.Sender.Name, Email: m.Sender.Address}}
	}

	mboxes := make([]string, 0, len(m.LabelIDs))
	for _, lid := range m.LabelIDs {
		if exposedMailboxes != nil {
			if _, ok := exposedMailboxes[lid]; !ok {
				continue
			}
		} else {
			// Skip virtual/non-mailbox system labels if mailbox set wasn't preloaded.
			if lid == proton.AllMailLabel || lid == proton.AllSentLabel || lid == proton.AllDraftsLabel ||
				lid == proton.StarredLabel || lid == proton.OutboxLabel {
				continue
			}
		}
		if !slices.Contains(mboxes, lid) {
			mboxes = append(mboxes, lid)
		}
	}

	// RFC 8621 §4.1.1: every Email must belong to at least one Mailbox.
	// Proton messages that live only under virtual/unexposed system labels (e.g. AllMail=5 or Snoozed=16)
	// fall back to Drafts, Sent, or Archive so clients never see empty mailboxIds.
	if len(mboxes) == 0 {
		fallback := fallbackMailboxForFlags(
			m.IsDraft() || slices.Contains(m.LabelIDs, proton.AllDraftsLabel),
			int64(m.Flags),
		)
		if slices.Contains(m.LabelIDs, proton.AllSentLabel) && !m.IsDraft() {
			fallback = proton.SentLabel
		}
		if exposedMailboxes != nil {
			if _, ok := exposedMailboxes[fallback]; !ok {
				if _, ok := exposedMailboxes[proton.ArchiveLabel]; ok {
					fallback = proton.ArchiveLabel
				} else if _, ok := exposedMailboxes[proton.InboxLabel]; ok {
					fallback = proton.InboxLabel
				}
			}
		}
		mboxes = append(mboxes, fallback)
	}

	extID := strings.Trim(strings.TrimSpace(m.ExternalID), "<>")

	return EmailRecord{
		ID:            m.ID,
		BlobID:        "m:" + m.ID,
		ThreadID:      threadID,
		AddressID:     m.AddressID,
		ExternalID:    extID,
		Subject:       m.Subject,
		Sender:        sender,
		From:          sender,
		To:            mailAddrsToJMAP(m.ToList),
		CC:            mailAddrsToJMAP(m.CCList),
		BCC:           mailAddrsToJMAP(m.BCCList),
		ReplyTo:       mailAddrsToJMAP(m.ReplyTos),
		Flags:         int64(m.Flags),
		Unread:        bool(m.Unread),
		Starred:       m.Starred(),
		IsDraft:       m.IsDraft(),
		IsReplied:     bool(m.IsReplied) || bool(m.IsRepliedAll),
		IsForwarded:   bool(m.IsForwarded),
		ReceivedAt:    m.Time,
		SentAt:        m.Time,
		Size:          int64(m.Size),
		HasAttachment: m.NumAttachments > 0,
		MailboxIDs:    mboxes,
	}
}

func mailAddrsToJMAP(addrs []*mail.Address) []EmailAddress {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]EmailAddress, 0, len(addrs))
	for _, a := range addrs {
		if a == nil {
			continue
		}
		out = append(out, EmailAddress{Name: a.Name, Email: a.Address})
	}
	return out
}

func formatSearchAddrs(addrs []EmailAddress) string {
	if len(addrs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, a := range addrs {
		if i > 0 {
			b.WriteByte(' ')
		}
		if a.Name != "" {
			b.WriteString(a.Name)
			b.WriteByte(' ')
		}
		b.WriteString(a.Email)
	}
	return strings.ToLower(b.String())
}

// UpsertEmailMetadata inserts or updates an email's metadata and mailbox memberships.
// If invalidateBody is true (e.g. a draft's content changed), body_hydrated is reset to 0 and blob_id gets a new revision suffix.
func (s *Store) UpsertEmailMetadata(ctx context.Context, rec EmailRecord, invalidateBody bool) (changedTypes map[string]string, err error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	changedTypes, err = s.upsertEmailMetadataTx(ctx, tx, rec, invalidateBody)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changedTypes, nil
}

// UpsertEmailMetadataBatch upserts a batch of EmailRecords in a single SQLite transaction.
func (s *Store) UpsertEmailMetadataBatch(ctx context.Context, recs []EmailRecord) (changedTypes map[string]string, err error) {
	if len(recs) == 0 {
		return nil, nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	changedTypes = make(map[string]string)
	for _, rec := range recs {
		ct, err := s.upsertEmailMetadataTx(ctx, tx, rec, false)
		if err != nil {
			return nil, err
		}
		maps.Copy(changedTypes, ct)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changedTypes, nil
}

func (s *Store) upsertEmailMetadataTx(ctx context.Context, tx *sql.Tx, rec EmailRecord, invalidateBody bool) (map[string]string, error) {
	var (
		prevDeleted        int
		prevBlobID         string
		prevThreadID       string
		prevExternalID     string
		prevInReplyToJSON  string
		prevReferencesJSON string
		prevUnread         int
		prevStarred        int
		prevIsDraft        int
		prevIsReplied      int
		prevIsForwarded    int
		prevSubject        string
		prevSize           int64
		prevBodyHydrated   int
		prevBodyText       string
	)
	err := tx.QueryRowContext(ctx,
		`SELECT deleted, blob_id, thread_id, external_id, in_reply_to_json, references_json,
		        unread, starred, is_draft, is_replied, is_forwarded, subject, size, body_hydrated, body_text
		 FROM emails WHERE id = ?`, rec.ID,
	).Scan(&prevDeleted, &prevBlobID, &prevThreadID, &prevExternalID, &prevInReplyToJSON, &prevReferencesJSON,
		&prevUnread, &prevStarred, &prevIsDraft, &prevIsReplied, &prevIsForwarded, &prevSubject, &prevSize,
		&prevBodyHydrated, &prevBodyText)

	isNew := errors.Is(err, sql.ErrNoRows) || prevDeleted == 1
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	changedTypes := make(map[string]string)

	inReplyToJSON := mustJSON(rec.InReplyTo)
	referencesJSON := mustJSON(rec.References)
	hasNewExtID := rec.ExternalID != "" && rec.ExternalID != prevExternalID
	hasNewIRT := len(rec.InReplyTo) > 0 && inReplyToJSON != prevInReplyToJSON
	hasNewRefs := len(rec.References) > 0 && referencesJSON != prevReferencesJSON

	if s.threadingMode == ThreadingReferences {
		if isNew || hasNewExtID || hasNewIRT || hasNewRefs || !strings.HasPrefix(prevThreadID, "r:") {
			curTID := ""
			effIRT := rec.InReplyTo
			effRefs := rec.References
			if !isNew {
				curTID = prevThreadID
				if !invalidateBody {
					if len(effIRT) == 0 && prevInReplyToJSON != "" && prevInReplyToJSON != "[]" && prevInReplyToJSON != "null" {
						_ = json.Unmarshal([]byte(prevInReplyToJSON), &effIRT)
					}
					if len(effRefs) == 0 && prevReferencesJSON != "" && prevReferencesJSON != "[]" && prevReferencesJSON != "null" {
						_ = json.Unmarshal([]byte(prevReferencesJSON), &effRefs)
					}
				}
			}
			resolvedTID, mergeCT, err := s.resolveReferenceThreadTx(
				ctx, tx, rec.ID, curTID, cmp.Or(rec.ExternalID, prevExternalID), effIRT, effRefs,
			)
			if err != nil {
				return nil, err
			}
			rec.ThreadID = resolvedTID
			maps.Copy(changedTypes, mergeCT)
		} else {
			rec.ThreadID = prevThreadID
		}
	} else if !isNew && rec.ThreadID == rec.ID && prevThreadID != "" && prevThreadID != rec.ID && !strings.HasPrefix(prevThreadID, "r:") {
		// Preserve existing thread_id if caller passed a fallback equal to rec.ID and we already knew a real ConversationID.
		rec.ThreadID = prevThreadID
	}

	blobID := rec.BlobID
	if blobID == "" {
		blobID = "m:" + rec.ID
	}
	if !isNew && prevBlobID != "" && !invalidateBody {
		blobID = prevBlobID
	} else if invalidateBody {
		// Bump revision suffix on blob_id so clients re-fetch the mutated draft content.
		var rev int
		if idx := strings.LastIndexByte(prevBlobID, ':'); idx > 1 {
			if n, parseErr := strconv.Atoi(prevBlobID[idx+1:]); parseErr == nil {
				rev = n
			}
		}
		blobID = "m:" + rec.ID + ":" + strconv.Itoa(rev+1)
	}

	// Read previous mailboxes to detect membership diff.
	prevMboxes := make(map[string]struct{})
	if !isNew {
		rows, err := tx.QueryContext(ctx, `SELECT mailbox_id FROM email_mailboxes WHERE email_id = ?`, rec.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var mid string
			if err := rows.Scan(&mid); err != nil {
				_ = rows.Close()
				return nil, err
			}
			prevMboxes[mid] = struct{}{}
		}
		_ = rows.Close()
	}

	newMboxes := make(map[string]struct{}, len(rec.MailboxIDs))
	for _, mid := range rec.MailboxIDs {
		newMboxes[mid] = struct{}{}
	}

	mboxesChanged := len(prevMboxes) != len(newMboxes)
	if !mboxesChanged {
		for mid := range newMboxes {
			if _, ok := prevMboxes[mid]; !ok {
				mboxesChanged = true
				break
			}
		}
	}

	unreadInt := boolToInt(rec.Unread)
	starredInt := boolToInt(rec.Starred)
	draftInt := boolToInt(rec.IsDraft)
	repliedInt := boolToInt(rec.IsReplied)
	forwardedInt := boolToInt(rec.IsForwarded)
	hasAttInt := boolToInt(rec.HasAttachment)

	metaChanged := isNew || invalidateBody || mboxesChanged ||
		hasNewExtID || hasNewIRT || hasNewRefs ||
		prevThreadID != rec.ThreadID ||
		prevUnread != unreadInt ||
		prevStarred != starredInt ||
		prevIsDraft != draftInt ||
		prevIsReplied != repliedInt ||
		prevIsForwarded != forwardedInt ||
		prevSubject != rec.Subject ||
		prevSize != rec.Size

	if !metaChanged {
		if len(changedTypes) > 0 {
			return changedTypes, nil
		}
		return nil, nil
	}

	// If an existing draft changed on Proton (e.g. edited offline on webmail while Bridge was stopped),
	// invalidate its cached body & raw draft file so submission never sends stale cached RFC 822 bytes.
	if !isNew && (rec.IsDraft || prevIsDraft == 1) && (prevSubject != rec.Subject || prevSize != rec.Size || prevIsDraft != draftInt || invalidateBody) {
		invalidateBody = true
		s.DeleteDraftRaw(rec.ID)
	}

	senderJSON := mustJSON(rec.Sender)
	fromJSON := mustJSON(rec.From)
	toJSON := mustJSON(rec.To)
	ccJSON := mustJSON(rec.CC)
	bccJSON := mustJSON(rec.BCC)
	replyToJSON := mustJSON(rec.ReplyTo)

	fromSearch := formatSearchAddrs(rec.From)
	toSearch := formatSearchAddrs(rec.To)
	ccSearch := formatSearchAddrs(rec.CC)
	bccSearch := formatSearchAddrs(rec.BCC)

	bodyHydrated := prevBodyHydrated
	if isNew || invalidateBody {
		bodyHydrated = 0
		prevBodyText = ""
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO emails(
			id, blob_id, thread_id, address_id, external_id, subject,
			sender_json, from_json, to_json, cc_json, bcc_json, reply_to_json,
			from_search, to_search, cc_search, bcc_search,
			flags, unread, starred, is_draft, is_replied, is_forwarded,
			received_at, sent_at, size, has_attachment,
			in_reply_to_json, references_json,
			body_hydrated, deleted
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			blob_id = excluded.blob_id,
			thread_id = excluded.thread_id,
			address_id = excluded.address_id,
			external_id = CASE WHEN excluded.external_id != '' THEN excluded.external_id ELSE emails.external_id END,
			subject = excluded.subject,
			sender_json = excluded.sender_json,
			from_json = excluded.from_json,
			to_json = excluded.to_json,
			cc_json = excluded.cc_json,
			bcc_json = excluded.bcc_json,
			reply_to_json = excluded.reply_to_json,
			from_search = excluded.from_search,
			to_search = excluded.to_search,
			cc_search = excluded.cc_search,
			bcc_search = excluded.bcc_search,
			flags = excluded.flags,
			unread = excluded.unread,
			starred = excluded.starred,
			is_draft = excluded.is_draft,
			is_replied = excluded.is_replied,
			is_forwarded = excluded.is_forwarded,
			received_at = excluded.received_at,
			sent_at = CASE WHEN emails.body_hydrated = 1 AND excluded.body_hydrated = 1 THEN emails.sent_at ELSE excluded.sent_at END,
			size = excluded.size,
			has_attachment = CASE WHEN emails.body_hydrated = 1 AND excluded.body_hydrated = 1 THEN emails.has_attachment ELSE excluded.has_attachment END,
			in_reply_to_json = CASE WHEN excluded.in_reply_to_json != '[]' THEN excluded.in_reply_to_json ELSE emails.in_reply_to_json END,
			references_json = CASE WHEN excluded.references_json != '[]' THEN excluded.references_json ELSE emails.references_json END,
			body_hydrated = excluded.body_hydrated,
			hydrate_error = CASE WHEN excluded.body_hydrated = 0 THEN '' ELSE emails.hydrate_error END,
			deleted = 0
	`,
		rec.ID, blobID, rec.ThreadID, rec.AddressID, rec.ExternalID, rec.Subject,
		senderJSON, fromJSON, toJSON, ccJSON, bccJSON, replyToJSON,
		fromSearch, toSearch, ccSearch, bccSearch,
		rec.Flags, unreadInt, starredInt, draftInt, repliedInt, forwardedInt,
		rec.ReceivedAt, rec.SentAt, rec.Size, hasAttInt,
		inReplyToJSON, referencesJSON,
		bodyHydrated,
	); err != nil {
		return nil, err
	}

	if mboxesChanged || isNew {
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_mailboxes WHERE email_id = ?`, rec.ID); err != nil {
			return nil, err
		}
		for mid := range newMboxes {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO email_mailboxes(email_id, mailbox_id) VALUES(?, ?)`, rec.ID, mid); err != nil {
				return nil, err
			}
		}
	}

	// Keep FTS5 in sync.
	if err := upsertEmailFTSTx(ctx, tx, rec.ID, rec.Subject, fromSearch, toSearch, ccSearch, bccSearch, prevBodyText); err != nil {
		return nil, err
	}

	action := "updated"
	if isNew {
		action = "created"
	}
	emailSeq, err := s.recordChangeTx(ctx, tx, "Email", rec.ID, action)
	if err != nil {
		return nil, err
	}
	changedTypes["Email"] = s.FormatState(emailSeq)

	// Record Thread change.
	threadAction := "updated"
	if isNew {
		var threadCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM emails WHERE deleted = 0 AND thread_id = ?`, rec.ThreadID).Scan(&threadCount); err == nil && threadCount == 1 {
			threadAction = "created"
		}
	}
	threadSeq, err := s.recordChangeTx(ctx, tx, "Thread", rec.ThreadID, threadAction)
	if err != nil {
		return nil, err
	}
	changedTypes["Thread"] = s.FormatState(threadSeq)

	if !isNew && prevThreadID != "" && prevThreadID != rec.ThreadID {
		var prevRem int
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM emails WHERE deleted = 0 AND thread_id = ?`, prevThreadID).Scan(&prevRem)
		prevAction := "updated"
		if prevRem == 0 {
			prevAction = "destroyed"
		}
		if prevSeq, err := s.recordChangeTx(ctx, tx, "Thread", prevThreadID, prevAction); err == nil {
			changedTypes["Thread"] = s.FormatState(prevSeq)
		}
	}

	// Record Mailbox count updates for any affected mailbox.
	affectedMboxes := make(map[string]struct{})
	if isNew || prevUnread != unreadInt || mboxesChanged || prevThreadID != rec.ThreadID {
		for mid := range prevMboxes {
			affectedMboxes[mid] = struct{}{}
		}
		for mid := range newMboxes {
			affectedMboxes[mid] = struct{}{}
		}
	}
	for mid := range affectedMboxes {
		mboxSeq, err := s.recordChangeTx(ctx, tx, "Mailbox", mid, "updated")
		if err != nil {
			return nil, err
		}
		changedTypes["Mailbox"] = s.FormatState(mboxSeq)
	}

	return changedTypes, nil
}

// UpdateEmailBody stores hydrated headers, MIME structure, preview, and FTS5 body text for emailID.
// When reference threading is active and newly hydrated headers attach the email to an existing
// thread or bridge multiple threads, it updates thread_id and returns the changed JMAP states.
func (s *Store) UpdateEmailBody(ctx context.Context, emailID string, body HydratedBody) (map[string]string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevThreadID, prevExternalID, subject, fromSearch, toSearch, ccSearch, bccSearch string
	err = tx.QueryRowContext(ctx,
		`SELECT thread_id, external_id, subject, from_search, to_search, cc_search, bcc_search
		 FROM emails WHERE id = ? AND deleted = 0`,
		emailID,
	).Scan(&prevThreadID, &prevExternalID, &subject, &fromSearch, &toSearch, &ccSearch, &bccSearch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	inReplyToJSON := mustJSON(body.InReplyTo)
	referencesJSON := mustJSON(body.References)
	bodyStructStr := string(body.BodyStructure)

	if _, err := tx.ExecContext(ctx, `
		UPDATE emails SET
			external_id = CASE WHEN ? != '' THEN ? ELSE external_id END,
			sent_at = CASE WHEN ? > 0 THEN ? ELSE sent_at END,
			preview = ?,
			in_reply_to_json = ?,
			references_json = ?,
			raw_headers = ?,
			body_structure_json = ?,
			body_plain = ?,
			body_html = ?,
			body_text = ?,
			has_attachment = ?,
			body_hydrated = 1,
			hydrate_error = ''
		WHERE id = ?
	`,
		body.ExternalID, body.ExternalID,
		body.SentAt, body.SentAt,
		body.Preview,
		inReplyToJSON,
		referencesJSON,
		body.RawHeaders,
		bodyStructStr,
		body.BodyPlain,
		body.BodyHTML,
		body.BodyText,
		boolToInt(body.HasAttachment),
		emailID,
	); err != nil {
		return nil, err
	}

	if err := upsertEmailFTSTx(ctx, tx, emailID, subject, fromSearch, toSearch, ccSearch, bccSearch, body.BodyText); err != nil {
		return nil, err
	}

	changedTypes := make(map[string]string)
	if s.threadingMode == ThreadingReferences {
		resolvedTID, mergeCT, err := s.resolveReferenceThreadTx(
			ctx, tx, emailID, prevThreadID, cmp.Or(body.ExternalID, prevExternalID), body.InReplyTo, body.References,
		)
		if err != nil {
			return nil, err
		}
		maps.Copy(changedTypes, mergeCT)

		if resolvedTID != prevThreadID {
			if _, err := tx.ExecContext(ctx, `UPDATE emails SET thread_id = ? WHERE id = ?`, resolvedTID, emailID); err != nil {
				return nil, err
			}
			emailSeq, err := s.recordChangeTx(ctx, tx, "Email", emailID, "updated")
			if err != nil {
				return nil, err
			}
			changedTypes["Email"] = s.FormatState(emailSeq)

			tUpdSeq, err := s.recordChangeTx(ctx, tx, "Thread", resolvedTID, "updated")
			if err != nil {
				return nil, err
			}
			changedTypes["Thread"] = s.FormatState(tUpdSeq)

			var prevRem int
			_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM emails WHERE deleted = 0 AND thread_id = ?`, prevThreadID).Scan(&prevRem)
			prevAction := "updated"
			if prevRem == 0 {
				prevAction = "destroyed"
			}
			if tPrevSeq, err := s.recordChangeTx(ctx, tx, "Thread", prevThreadID, prevAction); err == nil {
				changedTypes["Thread"] = s.FormatState(tPrevSeq)
			}

			mbRows, err := tx.QueryContext(ctx, `SELECT mailbox_id FROM email_mailboxes WHERE email_id = ?`, emailID)
			if err != nil {
				return nil, err
			}
			var mboxIDs []string
			for mbRows.Next() {
				var mid string
				if err := mbRows.Scan(&mid); err != nil {
					_ = mbRows.Close()
					return nil, err
				}
				mboxIDs = append(mboxIDs, mid)
			}
			_ = mbRows.Close()
			if err := mbRows.Err(); err != nil {
				return nil, err
			}
			for _, mid := range mboxIDs {
				mbSeq, err := s.recordChangeTx(ctx, tx, "Mailbox", mid, "updated")
				if err != nil {
					return nil, err
				}
				changedTypes["Mailbox"] = s.FormatState(mbSeq)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changedTypes, nil
}

// MarkHydrateError records a non-transient body hydration error so the backfill worker skips it.
func (s *Store) MarkHydrateError(ctx context.Context, emailID, errMsg string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx, `UPDATE emails SET hydrate_error = ? WHERE id = ?`, errMsg, emailID)
	return err
}

// SoftDeleteEmail marks an email deleted, removes it from FTS5 & mailboxes, and records /changes entries.
func (s *Store) SoftDeleteEmail(ctx context.Context, emailID string) (map[string]string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	ct, err := s.softDeleteEmailTx(ctx, tx, emailID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ct, nil
}

func (s *Store) softDeleteEmailTx(ctx context.Context, tx *sql.Tx, emailID string) (map[string]string, error) {
	var (
		rowID    int64
		threadID string
	)
	err := tx.QueryRowContext(ctx, `SELECT rowid, thread_id FROM emails WHERE id = ? AND deleted = 0`, emailID).Scan(&rowID, &threadID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx, `SELECT mailbox_id FROM email_mailboxes WHERE email_id = ?`, emailID)
	if err != nil {
		return nil, err
	}
	var mboxes []string
	for rows.Next() {
		var mid string
		if err := rows.Scan(&mid); err != nil {
			_ = rows.Close()
			return nil, err
		}
		mboxes = append(mboxes, mid)
	}
	_ = rows.Close()

	if _, err := tx.ExecContext(ctx, `UPDATE emails SET deleted = 1 WHERE id = ?`, emailID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM email_mailboxes WHERE email_id = ?`, emailID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM email_keywords WHERE email_id = ?`, emailID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM email_thread_refs WHERE email_id = ?`, emailID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM emails_fts WHERE rowid = ?`, rowID); err != nil {
		return nil, err
	}

	changedTypes := make(map[string]string)

	emailSeq, err := s.recordChangeTx(ctx, tx, "Email", emailID, "destroyed")
	if err != nil {
		return nil, err
	}
	changedTypes["Email"] = s.FormatState(emailSeq)

	var remaining int
	_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM emails WHERE deleted = 0 AND thread_id = ?`, threadID).Scan(&remaining)
	threadAction := "updated"
	if remaining == 0 {
		threadAction = "destroyed"
	}
	threadSeq, err := s.recordChangeTx(ctx, tx, "Thread", threadID, threadAction)
	if err != nil {
		return nil, err
	}
	changedTypes["Thread"] = s.FormatState(threadSeq)

	for _, mid := range mboxes {
		mboxSeq, err := s.recordChangeTx(ctx, tx, "Mailbox", mid, "updated")
		if err != nil {
			return nil, err
		}
		changedTypes["Mailbox"] = s.FormatState(mboxSeq)
	}

	return changedTypes, nil
}

// ReconcileEmailIDs soft-deletes any locally active email whose ID is not present in liveIDs.
func (s *Store) ReconcileEmailIDs(ctx context.Context, liveIDs map[string]struct{}) (map[string]string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT id FROM emails WHERE deleted = 0`)
	if err != nil {
		return nil, err
	}
	var stale []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if _, ok := liveIDs[id]; !ok {
			stale = append(stale, id)
		}
	}
	_ = rows.Close()

	changedTypes := make(map[string]string)
	for _, id := range stale {
		ct, err := s.softDeleteEmailTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		maps.Copy(changedTypes, ct)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changedTypes, nil
}

// ListUnhydratedEmailIDs returns up to limit email IDs needing full body hydration, newest first.
func (s *Store) ListUnhydratedEmailIDs(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id FROM emails WHERE deleted = 0 AND body_hydrated = 0 AND hydrate_error = '' ORDER BY received_at DESC, id ASC LIMIT ?`,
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

// HydrationStats returns (hydratedCount, totalActiveCount).
func (s *Store) HydrationStats(ctx context.Context) (hydrated, total int, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN body_hydrated = 1 THEN 1 ELSE 0 END), 0),
		       COUNT(*)
		FROM emails WHERE deleted = 0
	`).Scan(&hydrated, &total)
	return hydrated, total, err
}

// GetEmails fetches EmailRecords by ID (or all active emails if ids == nil, capped by maxLimit).
func (s *Store) GetEmails(ctx context.Context, ids []string) ([]EmailRecord, []string, string, error) {
	st, err := s.State(ctx, "Email")
	if err != nil {
		return nil, nil, "", err
	}
	if ids != nil && len(ids) == 0 {
		return []EmailRecord{}, []string{}, st, nil
	}

	const selectCols = `
		SELECT id, blob_id, thread_id, address_id, external_id, subject,
		       sender_json, from_json, to_json, cc_json, bcc_json, reply_to_json,
		       flags, unread, starred, is_draft, is_replied, is_forwarded,
		       received_at, sent_at, size, has_attachment, preview,
		       in_reply_to_json, references_json, raw_headers, body_structure_json,
		       body_plain, body_html, body_text, body_hydrated, hydrate_error
		FROM emails WHERE deleted = 0`

	var rows *sql.Rows
	if ids == nil {
		rows, err = s.db.QueryContext(ctx, selectCols+` ORDER BY received_at DESC, id ASC`)
	} else {
		placeholders := strings.Repeat("?,", len(ids))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		rows, err = s.db.QueryContext(ctx, selectCols+` AND id IN (`+placeholders+`)`, args...)
	}
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	byID := make(map[string]EmailRecord)
	var ordered []string
	for rows.Next() {
		var (
			r                                                            EmailRecord
			senderJ, fromJ, toJ, ccJ, bccJ, replyToJ                     string
			unreadI, starredI, draftI, repliedI, forwardedI, hasAttI, hI int
			inReplyToJ, refsJ, bodyStructS                               string
		)
		if err := rows.Scan(
			&r.ID, &r.BlobID, &r.ThreadID, &r.AddressID, &r.ExternalID, &r.Subject,
			&senderJ, &fromJ, &toJ, &ccJ, &bccJ, &replyToJ,
			&r.Flags, &unreadI, &starredI, &draftI, &repliedI, &forwardedI,
			&r.ReceivedAt, &r.SentAt, &r.Size, &hasAttI, &r.Preview,
			&inReplyToJ, &refsJ, &r.RawHeaders, &bodyStructS,
			&r.BodyPlain, &r.BodyHTML, &r.BodyText, &hI, &r.HydrateError,
		); err != nil {
			return nil, nil, "", err
		}
		r.Unread = unreadI == 1
		r.Starred = starredI == 1
		r.IsDraft = draftI == 1
		r.IsReplied = repliedI == 1
		r.IsForwarded = forwardedI == 1
		r.HasAttachment = hasAttI == 1
		r.BodyHydrated = hI == 1
		_ = json.Unmarshal([]byte(senderJ), &r.Sender)
		_ = json.Unmarshal([]byte(fromJ), &r.From)
		_ = json.Unmarshal([]byte(toJ), &r.To)
		_ = json.Unmarshal([]byte(ccJ), &r.CC)
		_ = json.Unmarshal([]byte(bccJ), &r.BCC)
		_ = json.Unmarshal([]byte(replyToJ), &r.ReplyTo)
		_ = json.Unmarshal([]byte(inReplyToJ), &r.InReplyTo)
		_ = json.Unmarshal([]byte(refsJ), &r.References)
		if bodyStructS != "" {
			r.BodyStructure = json.RawMessage(bodyStructS)
		}
		byID[r.ID] = r
		ordered = append(ordered, r.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, "", err
	}

	if len(ordered) > 0 {
		if err := s.populateEmailRelations(ctx, ordered, byID); err != nil {
			return nil, nil, "", err
		}
	}

	if ids == nil {
		list := make([]EmailRecord, 0, len(ordered))
		for _, id := range ordered {
			list = append(list, byID[id])
		}
		return list, []string{}, st, nil
	}

	list := make([]EmailRecord, 0, len(ids))
	notFound := make([]string, 0)
	for _, id := range ids {
		if r, ok := byID[id]; ok {
			list = append(list, r)
		} else {
			notFound = append(notFound, id)
		}
	}
	return list, notFound, st, nil
}

func (s *Store) populateEmailRelations(ctx context.Context, ids []string, byID map[string]EmailRecord) error {
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}

	mRows, err := s.db.QueryContext(ctx,
		`SELECT email_id, mailbox_id FROM email_mailboxes WHERE email_id IN (`+placeholders+`)`,
		args...,
	)
	if err != nil {
		return err
	}
	for mRows.Next() {
		var eid, mid string
		if err := mRows.Scan(&eid, &mid); err != nil {
			_ = mRows.Close()
			return err
		}
		r := byID[eid]
		r.MailboxIDs = append(r.MailboxIDs, mid)
		byID[eid] = r
	}
	_ = mRows.Close()

	kRows, err := s.db.QueryContext(ctx,
		`SELECT email_id, keyword FROM email_keywords WHERE email_id IN (`+placeholders+`)`,
		args...,
	)
	if err != nil {
		return err
	}
	for kRows.Next() {
		var eid, kw string
		if err := kRows.Scan(&eid, &kw); err != nil {
			_ = kRows.Close()
			return err
		}
		r := byID[eid]
		r.CustomKeywords = append(r.CustomKeywords, kw)
		byID[eid] = r
	}
	return kRows.Close()
}

// SetEmailCustomKeywords updates non-Proton local JMAP keywords (e.g. $mdnsent) on emailID.
func (s *Store) SetEmailCustomKeywords(ctx context.Context, emailID string, add, remove []string) (string, error) {
	if len(add) == 0 && len(remove) == 0 {
		return s.State(ctx, "Email")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	for _, kw := range add {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO email_keywords(email_id, keyword) VALUES(?, ?)`, emailID, kw); err != nil {
			return "", err
		}
	}
	for _, kw := range remove {
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_keywords WHERE email_id = ? AND keyword = ?`, emailID, kw); err != nil {
			return "", err
		}
	}

	seq, err := s.recordChangeTx(ctx, tx, "Email", emailID, "updated")
	if err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	return s.FormatState(seq), nil
}

// GetThreads fetches JMAP Thread objects ordered by received_at ASC per RFC 8621 §3.
func (s *Store) GetThreads(ctx context.Context, ids []string) ([]ThreadRecord, []string, string, error) {
	st, err := s.State(ctx, "Thread")
	if err != nil {
		return nil, nil, "", err
	}
	if len(ids) == 0 {
		return []ThreadRecord{}, []string{}, st, nil
	}

	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT thread_id, id FROM emails WHERE deleted = 0 AND thread_id IN (`+placeholders+`) ORDER BY received_at ASC, id ASC`,
		args...,
	)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	byThread := make(map[string][]string)
	for rows.Next() {
		var tid, eid string
		if err := rows.Scan(&tid, &eid); err != nil {
			return nil, nil, "", err
		}
		byThread[tid] = append(byThread[tid], eid)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, "", err
	}

	list := make([]ThreadRecord, 0, len(ids))
	notFound := make([]string, 0)
	for _, tid := range ids {
		if eids, ok := byThread[tid]; ok && len(eids) > 0 {
			list = append(list, ThreadRecord{ID: tid, EmailIDs: eids})
		} else {
			notFound = append(notFound, tid)
		}
	}
	return list, notFound, st, nil
}

// SaveSubmission stores a new or updated EmailSubmission record and bumps EmailSubmission state.
func (s *Store) SaveSubmission(ctx context.Context, rec EmailSubmissionRecord) (string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	_ = tx.QueryRowContext(ctx, `SELECT 1 FROM email_submissions WHERE id = ?`, rec.ID).Scan(&exists)
	action := "created"
	if exists == 1 {
		action = "updated"
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO email_submissions(id, identity_id, email_id, thread_id, envelope_json, send_at, undo_status, delivery_status_json)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			undo_status = excluded.undo_status,
			delivery_status_json = excluded.delivery_status_json
	`, rec.ID, rec.IdentityID, rec.EmailID, rec.ThreadID, rec.EnvelopeJSON, rec.SendAt, rec.UndoStatus, rec.DeliveryStatus); err != nil {
		return "", err
	}

	seq, err := s.recordChangeTx(ctx, tx, "EmailSubmission", rec.ID, action)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return s.FormatState(seq), nil
}

// GetSubmissions retrieves EmailSubmission records by ID (or all if ids == nil).
func (s *Store) GetSubmissions(ctx context.Context, ids []string) ([]EmailSubmissionRecord, []string, string, error) {
	st, err := s.State(ctx, "EmailSubmission")
	if err != nil {
		return nil, nil, "", err
	}
	if ids != nil && len(ids) == 0 {
		return []EmailSubmissionRecord{}, []string{}, st, nil
	}

	var rows *sql.Rows
	if ids == nil {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, identity_id, email_id, thread_id, envelope_json, send_at, undo_status, delivery_status_json
			 FROM email_submissions ORDER BY send_at DESC, id ASC`)
	} else {
		placeholders := strings.Repeat("?,", len(ids))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, identity_id, email_id, thread_id, envelope_json, send_at, undo_status, delivery_status_json
			 FROM email_submissions WHERE id IN (`+placeholders+`)`, args...)
	}
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	byID := make(map[string]EmailSubmissionRecord)
	var ordered []EmailSubmissionRecord
	for rows.Next() {
		var r EmailSubmissionRecord
		if err := rows.Scan(&r.ID, &r.IdentityID, &r.EmailID, &r.ThreadID, &r.EnvelopeJSON, &r.SendAt, &r.UndoStatus, &r.DeliveryStatus); err != nil {
			return nil, nil, "", err
		}
		byID[r.ID] = r
		ordered = append(ordered, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, "", err
	}

	if ids == nil {
		return ordered, []string{}, st, nil
	}

	list := make([]EmailSubmissionRecord, 0, len(ids))
	notFound := make([]string, 0)
	for _, id := range ids {
		if r, ok := byID[id]; ok {
			list = append(list, r)
		} else {
			notFound = append(notFound, id)
		}
	}
	return list, notFound, st, nil
}

// QuerySubmissions filters EmailSubmission IDs by emailIds, identityIds, threadIds, undoStatus.
func (s *Store) QuerySubmissions(ctx context.Context, emailIDs, identityIDs, threadIDs []string, undoStatus string) ([]string, string, error) {
	st, err := s.State(ctx, "EmailSubmission")
	if err != nil {
		return nil, "", err
	}

	var where []string
	var args []any

	addIn := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		ph := strings.Repeat("?,", len(vals))
		where = append(where, col+" IN ("+ph[:len(ph)-1]+")")
		for _, v := range vals {
			args = append(args, v)
		}
	}
	addIn("email_id", emailIDs)
	addIn("identity_id", identityIDs)
	addIn("thread_id", threadIDs)
	if undoStatus != "" {
		where = append(where, "undo_status = ?")
		args = append(args, undoStatus)
	}

	q := `SELECT id FROM email_submissions`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY send_at DESC, id ASC`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, "", err
		}
		ids = append(ids, id)
	}
	return ids, st, rows.Err()
}

// DeleteSubmission deletes a submission record.
func (s *Store) DeleteSubmission(ctx context.Context, id string) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `DELETE FROM email_submissions WHERE id = ?`, id)
	if err != nil {
		return false, "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		_ = tx.Rollback()
		st, err := s.State(ctx, "EmailSubmission")
		return false, st, err
	}

	seq, err := s.recordChangeTx(ctx, tx, "EmailSubmission", id, "destroyed")
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

func upsertEmailFTSTx(ctx context.Context, tx *sql.Tx, emailID, subject, fromText, toText, ccText, bccText, bodyText string) error {
	var rowID int64
	if err := tx.QueryRowContext(ctx, `SELECT rowid FROM emails WHERE id = ?`, emailID).Scan(&rowID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM emails_fts WHERE rowid = ?`, rowID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO emails_fts(rowid, email_id, subject, from_text, to_text, cc_text, bcc_text, body_text) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		rowID, emailID, subject, fromText, toText, ccText, bccText, bodyText,
	)
	return err
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
